//! Crate-level tests: profile model, built-ins, validation, store.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn parse(text: &str) -> Profile {
    parse_profile(text, "test").unwrap_or_else(|e| panic!("{e}"))
}

fn parse_err(text: &str) -> String {
    parse_profile(text, "test")
        .expect_err("expected a parse error")
        .to_string()
}

fn builtin_profile(name: &str) -> Profile {
    parse_profile(
        builtin::get(name).unwrap_or_else(|| panic!("no builtin {name}")),
        name,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// A unique temporary profile root, removed on drop.
struct TempRoot {
    dir: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fastdpi-config-test-{}-{n}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn store(&self) -> ProfileStore {
        ProfileStore::new(Paths::with_root(&self.dir))
    }
    fn write_profile(&self, name: &str, text: &str) -> PathBuf {
        let path = Paths::with_root(&self.dir).profile_file(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn structure_err(p: &Profile) -> (String, String) {
    match p.validate_structure() {
        Err(ConfigError::Invalid { field, message }) => (field, message),
        Err(ConfigError::InvalidName(n)) => ("name".into(), n),
        other => panic!("expected a validation error, got {other:?}"),
    }
}

fn warnings(p: &Profile) -> Vec<String> {
    p.validate_structure().unwrap_or_else(|e| panic!("{e}"))
}

// ---------------------------------------------------------------------------
// strategy grammar lint (independent of fastdpi-desync's parser)
// ---------------------------------------------------------------------------

/// Checks `s` against the strategy grammar documented in
/// `fastdpi-desync/src/lib.rs`, so the built-in strings stay grammatical
/// even while that parser is not available.
fn lint_strategy(s: &str) -> Result<(), String> {
    fn split_top(s: &str) -> Result<Vec<&str>, String> {
        let mut out = Vec::new();
        let (mut depth, mut start) = (0i32, None);
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err("unbalanced ')'".into());
                    }
                }
                c if c.is_whitespace() && depth == 0 => {
                    if let Some(st) = start.take() {
                        out.push(&s[st..i]);
                    }
                    continue;
                }
                _ => {}
            }
            if start.is_none() {
                start = Some(i);
            }
        }
        if depth != 0 {
            return Err("unbalanced '('".into());
        }
        if let Some(st) = start {
            out.push(&s[st..]);
        }
        Ok(out)
    }
    fn is_pos(a: &str) -> bool {
        let num = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if num(a.strip_prefix('-').unwrap_or(a)) {
            return true;
        }
        let markers = [
            "midsni", "endsni", "sniext", "sni", "midhost", "endhost", "host", "method",
        ];
        markers.iter().any(|m| {
            a.strip_prefix(m).is_some_and(|rest| {
                rest.is_empty()
                    || rest
                        .strip_prefix('+')
                        .or_else(|| rest.strip_prefix('-'))
                        .is_some_and(num)
            })
        })
    }
    fn fake_opt(a: &str) -> Result<(), String> {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got '{a}'"))?;
        let (k, v) = (k.trim(), v.trim());
        let ok = match k {
            "ttl" => {
                v == "auto"
                    || v.parse::<u8>().is_ok_and(|n| n >= 1)
                    || v.strip_prefix("auto:").is_some_and(|r| {
                        let parts: Vec<&str> = r.split(':').collect();
                        parts.len() == 3
                            && parts[0].parse::<i8>().is_ok()
                            && parts[1].parse::<u8>().is_ok()
                            && parts[2].parse::<u8>().is_ok()
                    })
            }
            "fooling" => v.split('|').all(|f| {
                matches!(
                    f.trim(),
                    "ttl" | "badsum" | "badseq" | "md5sig" | "datanoack"
                )
            }),
            "repeat" => v.parse::<u8>().is_ok_and(|n| (1..=20).contains(&n)),
            "payload" => {
                matches!(v, "auto" | "random" | "zero")
                    || v.strip_prefix("sni:").is_some_and(|h| !h.is_empty())
                    || v.strip_prefix("hex:").is_some_and(|h| {
                        !h.is_empty()
                            && h.len() % 2 == 0
                            && h.bytes().all(|b| b.is_ascii_hexdigit())
                    })
            }
            _ => return Err(format!("unknown fake option '{k}'")),
        };
        if ok {
            Ok(())
        } else {
            Err(format!("bad value for {k}: '{v}'"))
        }
    }

    let actions = split_top(s)?;
    let mut segmentation = 0;
    for action in &actions {
        let (name, args): (&str, Option<Vec<&str>>) = match action.find('(') {
            Some(i) => {
                let inner = action[i + 1..]
                    .strip_suffix(')')
                    .ok_or_else(|| format!("'{action}' must end with ')'"))?;
                (
                    &action[..i],
                    Some(inner.split(',').map(str::trim).collect()),
                )
            }
            None => (action, None),
        };
        let args = args.unwrap_or_default();
        if args.iter().any(|a| a.is_empty()) && !args.is_empty() {
            return Err(format!("empty argument in '{action}'"));
        }
        match name {
            "split" | "disorder" => {
                segmentation += 1;
                if args.is_empty() || !args.iter().all(|a| is_pos(a)) {
                    return Err(format!("'{action}' needs one or more positions"));
                }
            }
            "fakedsplit" | "fakeddisorder" => {
                segmentation += 1;
                let npos = args.iter().take_while(|a| is_pos(a)).count();
                if npos == 0 {
                    return Err(format!("'{action}' needs at least one position"));
                }
                for a in &args[npos..] {
                    fake_opt(a)?;
                }
            }
            "fake" => {
                for a in &args {
                    fake_opt(a)?;
                }
            }
            "ipfrag" => {
                if args.len() != 1 || !is_pos(args[0]) {
                    return Err(format!("'{action}' needs exactly one position"));
                }
            }
            "hostcase" | "hostmixcase" | "hostspace" => {
                if !args.is_empty() {
                    return Err(format!("'{name}' takes no arguments"));
                }
            }
            "drop" | "pass" => {
                if !args.is_empty() || actions.len() != 1 {
                    return Err(format!("'{name}' takes no arguments and must be alone"));
                }
            }
            other => return Err(format!("unknown action '{other}'")),
        }
    }
    if segmentation > 1 {
        return Err("more than one segmentation action".into());
    }
    Ok(())
}

#[test]
fn lint_accepts_documented_examples_and_rejects_garbage() {
    for ok in [
        "fake(ttl=auto) disorder(2)",
        "fake(fooling=badseq|badsum, repeat=2) split(1, midsni)",
        "fakedsplit(midsni, fooling=md5sig)",
        "hostcase hostmixcase split(host+1)",
        "drop",
        "fake",
        "fake(ttl=auto:-1:3:20, payload=sni:www.google.com)",
        "split(-5, sni+1, midsni-2, endhost)",
    ] {
        lint_strategy(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in [
        "split",
        "split(1) disorder(2)",
        "drop fake",
        "fake(ttl=0)",
        "fake(repeat=21)",
        "fake(fooling=nope)",
        "splitt(1)",
        "split(1",
        "split(1,)",
        "ipfrag(1, 2)",
        "hostcase(1)",
    ] {
        assert!(lint_strategy(bad).is_err(), "{bad} should be rejected");
    }
}

/// Every strategy text in `p` with its field name.
fn all_strategies(p: &Profile) -> Vec<(String, String)> {
    validate::strategy_fields(p)
        .into_iter()
        .map(|(f, s)| (f, s.as_str().to_owned()))
        .collect()
}

#[test]
fn every_builtin_strategy_is_grammatical() {
    for &(name, _) in builtin::profiles() {
        for (field, text) in all_strategies(&builtin_profile(name)) {
            lint_strategy(&text).unwrap_or_else(|e| panic!("{name} {field} = '{text}': {e}"));
        }
    }
    for (field, text) in all_strategies(&Profile::default()) {
        lint_strategy(&text).unwrap_or_else(|e| panic!("default {field} = '{text}': {e}"));
    }
}

// ---------------------------------------------------------------------------
// defaults and built-ins
// ---------------------------------------------------------------------------

#[test]
fn default_toml_equals_profile_default() {
    assert_eq!(builtin_profile("default"), Profile::default());
}

#[test]
fn builtins_are_sorted_unique_and_complete() {
    let names: Vec<&str> = builtin::names().collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        names, sorted,
        "builtin::profiles() must be sorted and unique"
    );
    for required in [
        "default",
        "turkey",
        "discord",
        "browsers",
        "minimal",
        "aggressive",
        "game-safe",
    ] {
        assert!(
            builtin::get(required).is_some(),
            "missing built-in '{required}'"
        );
    }
    assert!(builtin::get("nope").is_none());
}

#[test]
fn every_builtin_parses_and_validates_structurally() {
    for &(name, text) in builtin::profiles() {
        let p = parse_profile(text, name).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(p.name, name, "name key of built-in '{name}'");
        assert!(
            !p.description.is_empty(),
            "built-in '{name}' needs a description"
        );
        assert!(p.extends.is_none(), "built-ins are self-contained");
        let warnings = p
            .validate_structure()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // Only `aggressive` is expected to warn (global scope + all hosts is
        // its whole point); every other built-in must be warning-free.
        if name == "aggressive" {
            assert_eq!(warnings.len(), 1, "{name}: {warnings:?}");
            assert!(warnings[0].contains("targets.all"), "{warnings:?}");
        } else {
            assert!(warnings.is_empty(), "{name}: {warnings:?}");
        }
    }
}

#[test]
#[ignore = "needs fastdpi-desync"]
fn every_builtin_validates_fully() {
    for &(name, _) in builtin::profiles() {
        builtin_profile(name)
            .validate()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    Profile::default().validate().unwrap();
}

#[test]
fn every_builtin_round_trips_through_to_toml() {
    for &(name, _) in builtin::profiles() {
        let p = builtin_profile(name);
        let text = p.to_toml();
        let back =
            parse_profile(&text, "round trip").unwrap_or_else(|e| panic!("{name}: {e}\n{text}"));
        assert_eq!(back, p, "{name}");
    }
}

#[test]
fn to_toml_round_trips_optional_and_free_form_fields() {
    let mut p = Profile {
        extends: Some("turkey".into()),
        ..Profile::default()
    };
    p.dns.upstream_v6 = Some("[2a02:6b8::feed:0ff]:1253".parse().unwrap());
    p.plugins.enabled = vec!["logger".into()];
    p.plugins.settings =
        toml::from_str("[logger]\nlevel = \"debug\"\nlimits = [1, 2]\n[logger.nested]\nx = 1")
            .unwrap();
    p.tls.ports = "443, 8443, 50000-50100".parse().unwrap();
    let text = p.to_toml();
    assert_eq!(parse(&text), p, "{text}");
    assert!(
        !Profile::default().to_toml().contains("upstream-v6"),
        "None fields are omitted"
    );
}

#[test]
fn turkey_profile_semantics() {
    let p = builtin_profile("turkey");
    assert_eq!(p.dns.mode, DnsMode::Redirect);
    assert_eq!(p.dns.upstream, "77.88.8.8:1253".parse().unwrap());
    assert!(p.dns.only_targets);
    assert_eq!(p.targets.lists, ["tr-blocked", "discord", "roblox"]);
    assert!(p.targets.auto_hostlist);
    assert_eq!(p.tls.strategy.as_str(), "fake(ttl=auto) disorder(2)");
    let chain: Vec<&str> = p.tls.chain().map(StrategySpec::as_str).collect();
    assert_eq!(
        &chain[..3],
        [
            "fake(ttl=auto) disorder(2)",
            "fake(fooling=badseq|badsum) disorder(2)",
            "fake(ttl=5) split(2)"
        ]
    );
    assert!(chain.len() > 3, "stronger strategies follow");
    assert_eq!(p.quic.action, QuicAction::Block);
    assert_eq!(p.http.ports, PortSet::single(80));
}

#[test]
fn discord_profile_semantics() {
    let p = builtin_profile("discord");
    assert_eq!(p.scope.mode, ScopeMode::Apps);
    for exe in builtin::DISCORD_PROCESSES
        .iter()
        .chain(builtin::BROWSER_PROCESSES)
    {
        assert!(
            p.scope.apps.iter().any(|a| a == exe),
            "discord profile misses {exe}"
        );
    }
    assert!(
        !p.scope
            .apps
            .iter()
            .any(|a| a.eq_ignore_ascii_case("Update.exe")),
        "Update.exe is not Discord"
    );
    assert_eq!(p.targets.lists, ["discord"]);
    assert!(!p.targets.all);
    assert!(p.voice.enabled && p.voice.discord);
}

#[test]
fn browsers_profile_semantics() {
    let p = builtin_profile("browsers");
    assert_eq!(p.scope.mode, ScopeMode::Apps);
    assert_eq!(p.scope.apps, builtin::BROWSER_PROCESSES);
    for exe in [
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "yandex.exe",
        "browser.exe",
        "zen.exe",
        "librewolf.exe",
        "waterfox.exe",
        "thorium.exe",
        "arc.exe",
    ] {
        assert!(
            p.scope.apps.iter().any(|a| a == exe),
            "browsers profile misses {exe}"
        );
    }
    assert!(p.targets.all && p.targets.auto_hostlist);
}

#[test]
fn minimal_profile_has_no_fakes() {
    let p = builtin_profile("minimal");
    assert_eq!(p.tls.strategy.as_str(), "split(1)");
    for spec in p.tls.chain().chain(p.http.chain()) {
        assert!(
            !spec.as_str().contains("fake"),
            "minimal must not use fakes: {spec}"
        );
    }
    assert_eq!(p.quic.action, QuicAction::Pass);
}

#[test]
fn aggressive_profile_semantics() {
    let p = builtin_profile("aggressive");
    assert!(p.targets.all);
    assert_eq!(p.quic.action, QuicAction::Block);
    assert!(
        p.tls.strategy.as_str().matches("fake(").count() >= 2,
        "multi-fake"
    );
    assert!(p.tls.strategy.as_str().contains("disorder"));
    let w = warnings(&p);
    assert!(
        w.iter().any(|w| w.contains("targets.all")),
        "global+all must warn: {w:?}"
    );
}

#[test]
fn game_safe_profile_semantics() {
    let p = builtin_profile("game-safe");
    assert_eq!(p.scope.mode, ScopeMode::Apps, "never global");
    for exe in builtin::DISCORD_PROCESSES
        .iter()
        .chain(builtin::BROWSER_PROCESSES)
    {
        assert!(
            p.scope.apps.iter().any(|a| a == exe),
            "game-safe misses {exe}"
        );
    }
    assert_eq!(
        p.scope.apps.len(),
        builtin::DISCORD_PROCESSES.len() + builtin::BROWSER_PROCESSES.len()
    );
    assert_eq!(p.anticheat.mode, AntiCheatMode::Pause);
    assert!(p.anticheat.unload_driver);
    for proc_name in builtin::ANTICHEAT_PROCESSES {
        assert!(
            p.anticheat.processes.iter().any(|x| x == proc_name),
            "game-safe misses {proc_name}"
        );
    }
    assert!(p.anticheat.resume_delay >= AntiCheatConfig::default().resume_delay);
}

#[test]
fn section_defaults() {
    let tls = TcpRule::default();
    assert!(tls.enabled);
    assert_eq!(tls.ports, PortSet::single(443));
    assert_eq!(tls.strategy.as_str(), "fake(ttl=auto) disorder(2)");
    assert!(!tls.fallback.is_empty());

    let http = TcpRule::http_default();
    assert_eq!(http.ports, PortSet::single(80));
    assert_eq!(http.strategy.as_str(), "hostcase split(host+1)");
    assert_eq!(http.fallback.len(), 2);

    let quic = QuicRule::default();
    assert!(quic.enabled);
    assert_eq!(
        (quic.action, quic.strategy.as_str()),
        (QuicAction::Block, "fake(repeat=6)")
    );

    let voice = VoiceRule::default();
    assert!(!voice.enabled && voice.discord && voice.stun);
    assert_eq!(voice.ports.to_string(), "19294-19344, 50000-65535");
    assert_eq!(voice.strategy.as_str(), "fake(repeat=6, ttl=auto)");

    assert_eq!(
        AntiCheatConfig::default().processes.len(),
        builtin::ANTICHEAT_PROCESSES.len()
    );
}

// ---------------------------------------------------------------------------
// parsing semantics
// ---------------------------------------------------------------------------

#[test]
fn empty_document_is_default_profile_without_identity() {
    let p = parse("");
    assert_eq!(
        p,
        Profile {
            name: String::new(),
            description: String::new(),
            ..Profile::default()
        }
    );
}

#[test]
fn empty_section_tables_take_default_profile_values() {
    let p = parse(
        "[scope]\n[targets]\n[tls]\n[http]\n[quic]\n[voice]\n[dns]\n[auto]\n[anticheat]\n[plugins]\n[advanced]\n",
    );
    assert_eq!(
        p,
        Profile {
            name: String::new(),
            description: String::new(),
            ..Profile::default()
        }
    );
}

#[test]
fn partial_http_table_keeps_http_defaults() {
    let p = parse("[http]\nstrategy = \"split(2)\"\n");
    assert_eq!(p.http.strategy.as_str(), "split(2)");
    assert_eq!(
        p.http.ports,
        PortSet::single(80),
        "must not fall back to the TLS port"
    );
    assert_eq!(p.http.fallback, TcpRule::http_default().fallback);
    assert!(p.http.enabled);
    assert_eq!(p.tls, TcpRule::default(), "tls untouched");

    let p = parse("[http]\nenabled = false\n");
    assert_eq!(
        p.http,
        TcpRule {
            enabled: false,
            ..TcpRule::http_default()
        }
    );

    let p = parse("[http]\nports = [80, 8080]\nfallback = []\n");
    assert_eq!(p.http.ports.to_string(), "80, 8080");
    assert!(p.http.fallback.is_empty());
    assert_eq!(p.http.strategy, TcpRule::http_default().strategy);

    // Inline-table form behaves the same.
    let p = parse("http = { ports = \"8080\" }\n");
    assert_eq!(p.http.ports, PortSet::single(8080));
    assert_eq!(p.http.strategy, TcpRule::http_default().strategy);
}

#[test]
fn partial_tls_table_uses_tls_defaults() {
    let p = parse("[tls]\nstrategy = \"split(1)\"\n");
    assert_eq!(
        p.tls,
        TcpRule {
            strategy: "split(1)".into(),
            ..TcpRule::default()
        }
    );
}

#[test]
fn partial_targets_table_keeps_default_lists() {
    let p = parse("[targets]\ndomains = [\"example.com\"]\n");
    assert_eq!(p.targets.lists, Profile::default().targets.lists);
    assert_eq!(p.targets.domains, ["example.com"]);
    let p = parse("[targets]\nlists = []\n");
    assert!(p.targets.lists.is_empty());
}

#[test]
fn unknown_keys_are_reported() {
    let e = parse_err("[advanced]\nworkerz = 3\n");
    assert!(e.contains("workerz"), "{e}");
    assert!(e.contains("line 2"), "location is reported: {e}");
    let e = parse_err("[http]\nstrategey = \"split(1)\"\n");
    assert!(e.contains("strategey"), "{e}");
    let e = parse_err("[targets]\nauto_hostlist = true\n");
    assert!(
        e.contains("auto_hostlist"),
        "snake_case keys are typos: {e}"
    );
    let e = parse_err("profile-name = \"x\"\n");
    assert!(e.contains("profile-name"), "{e}");
    let e = parse_err("[tsl]\nenabled = true\n");
    assert!(e.contains("tsl"), "{e}");
    assert!(parse_err("[scope]\nmode = \"everything\"\n").contains("everything"));
    assert!(parse_profile("[dns]\nupstream = \"not-an-address\"\n", "t").is_err());
    assert!(parse_profile("[tls]\nports = \"0\"\n", "t").is_err());
    assert!(parse_profile("[http]\nports = 70000\n", "t").is_err());
    assert!(parse_profile("[http]\nenabled = \"yes\"\n", "t").is_err());
    assert!(parse_profile("http = 5\n", "t").is_err());
    assert!(parse_profile("not toml at all [", "t").is_err());
}

#[test]
fn parse_error_carries_origin() {
    match parse_profile("x = ", "my-origin.toml") {
        Err(ConfigError::Parse { origin, .. }) => assert_eq!(origin, "my-origin.toml"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn utf8_bom_is_accepted() {
    let p = parse("\u{feff}name = \"bom\"\n");
    assert_eq!(p.name, "bom");
}

#[test]
fn is_valid_name_rules() {
    for ok in ["a", "default", "game-safe", "my_profile2", &"x".repeat(64)] {
        assert!(is_valid_name(ok), "{ok}");
    }
    for bad in ["", "a b", "a/b", "..", "a.b", "ç", &"x".repeat(65), "a\\b"] {
        assert!(!is_valid_name(bad), "{bad}");
    }
}

// ---------------------------------------------------------------------------
// validation
// ---------------------------------------------------------------------------

#[test]
fn default_profile_has_no_structural_warnings() {
    assert!(
        warnings(&Profile::default()).is_empty(),
        "{:?}",
        warnings(&Profile::default())
    );
}

#[test]
fn app_names_must_be_executables() {
    let with_apps = |apps: &[&str]| Profile {
        scope: Scope {
            mode: ScopeMode::Apps,
            apps: apps.iter().map(|s| s.to_string()).collect(),
            exclude_apps: vec![],
        },
        ..Profile::default()
    };
    for ok in [
        &["chrome.exe"][..],
        &["Discord*"],
        &["CHROME.EXE"],
        &["League of Legends.exe"],
        &["a.exe", "b*"],
    ] {
        with_apps(ok)
            .validate_structure()
            .unwrap_or_else(|e| panic!("{ok:?}: {e}"));
    }
    for bad in [
        &["chrome"][..],
        &[".exe"],
        &[""],
        &[" chrome.exe"],
        &[r"C:\Program Files\chrome.exe"],
        &["bin/chrome.exe"],
        &["Disc*ord.exe"],
        &["Discord**"],
        &["*.exe"],
        &["chrome.exe?"],
        &["ok.exe", "bad"],
    ] {
        let (field, _) = structure_err(&with_apps(bad));
        assert!(field.starts_with("scope.apps["), "{bad:?} -> {field}");
    }
    let mut p = Profile::default();
    p.scope.exclude_apps = vec!["steam".into()];
    assert_eq!(structure_err(&p).0, "scope.exclude-apps[0]");
}

#[test]
fn apps_mode_requires_apps() {
    let mut p = Profile::default();
    p.scope.mode = ScopeMode::Apps;
    assert_eq!(structure_err(&p).0, "scope.apps");
}

#[test]
fn enabled_rules_need_ports() {
    let mut p = Profile::default();
    p.tls.ports = PortSet::default();
    assert_eq!(structure_err(&p).0, "tls.ports");
    p.tls.enabled = false;
    p.validate_structure().unwrap();

    let mut p = Profile::default();
    p.http.ports = PortSet::default();
    assert_eq!(structure_err(&p).0, "http.ports");

    let mut p = Profile::default();
    p.quic.ports = PortSet::default();
    assert_eq!(structure_err(&p).0, "quic.ports");

    let mut p = Profile::default();
    p.voice.ports = PortSet::default();
    p.validate_structure()
        .expect("voice is disabled by default");
    p.voice.enabled = true;
    assert_eq!(structure_err(&p).0, "voice.ports");
}

#[test]
fn numeric_ranges() {
    type Mutation = Box<dyn Fn(&mut Profile)>;
    let cases: Vec<(&str, Mutation)> = vec![
        ("advanced.workers", Box::new(|p| p.advanced.workers = 0)),
        ("advanced.workers", Box::new(|p| p.advanced.workers = 17)),
        (
            "advanced.fallback-ttl",
            Box::new(|p| p.advanced.fallback_ttl = 0),
        ),
        (
            "advanced.fallback-ttl",
            Box::new(|p| p.advanced.fallback_ttl = 65),
        ),
        (
            "advanced.queue-length",
            Box::new(|p| p.advanced.queue_length = 16),
        ),
        (
            "advanced.queue-time",
            Box::new(|p| p.advanced.queue_time = 20_000),
        ),
        (
            "advanced.max-flows",
            Box::new(|p| p.advanced.max_flows = 10),
        ),
        (
            "advanced.priority",
            Box::new(|p| p.advanced.priority = 30_001),
        ),
        (
            "auto.fail-threshold",
            Box::new(|p| p.auto.fail_threshold = 0),
        ),
        ("auto.window", Box::new(|p| p.auto.window = 9)),
        (
            "anticheat.resume-delay",
            Box::new(|p| p.anticheat.resume_delay = 3601),
        ),
    ];
    for (field, mutate) in cases {
        let mut p = Profile::default();
        mutate(&mut p);
        assert_eq!(structure_err(&p).0, field);
    }
    let mut p = Profile::default();
    p.advanced.workers = 16;
    p.advanced.fallback_ttl = 64;
    p.auto.fail_threshold = 1;
    p.auto.window = 10;
    p.validate_structure().unwrap();
}

#[test]
fn plugin_names_must_be_identifiers() {
    let mut p = Profile::default();
    p.plugins.enabled = vec!["good-one".into(), "bad name".into()];
    assert_eq!(structure_err(&p).0, "plugins.enabled[1]");
    p.plugins.enabled = vec!["../evil".into()];
    assert_eq!(structure_err(&p).0, "plugins.enabled[0]");
    p.plugins.enabled = vec!["dup".into(), "DUP".into()];
    assert_eq!(structure_err(&p).0, "plugins.enabled[1]");
    p.plugins.enabled = vec!["ok".into()];
    p.plugins.settings = toml::from_str("ok = 5").unwrap();
    assert_eq!(structure_err(&p).0, "plugins.settings.ok");
    p.plugins.settings = toml::from_str("[\"bad name\"]\nx = 1").unwrap();
    assert_eq!(structure_err(&p).0, "plugins.settings.bad name");
    p.plugins.settings = toml::from_str("[ok]\nx = 1").unwrap();
    p.validate_structure().unwrap();
}

#[test]
fn dns_checks() {
    let mut p = Profile::default();
    p.dns.upstream = "77.88.8.8:0".parse().unwrap();
    assert_eq!(structure_err(&p).0, "dns.upstream");
    p.dns.upstream = "[::1]:1253".parse().unwrap();
    assert_eq!(structure_err(&p).0, "dns.upstream");
    p.dns.upstream = "0.0.0.0:53".parse().unwrap();
    assert_eq!(structure_err(&p).0, "dns.upstream");

    let mut p = Profile::default();
    p.dns.upstream_v6 = Some("1.1.1.1:53".parse().unwrap());
    assert_eq!(structure_err(&p).0, "dns.upstream-v6");
    p.dns.upstream_v6 = Some("[2a02:6b8::feed:0ff]:0".parse().unwrap());
    assert_eq!(structure_err(&p).0, "dns.upstream-v6");

    let mut p = Profile::default();
    p.dns.mode = DnsMode::Redirect;
    p.targets = Targets {
        all: false,
        lists: vec![],
        domains: vec![],
        exclude: vec![],
        auto_hostlist: true,
    };
    let w = warnings(&p);
    assert!(w.iter().any(|w| w.contains("only-targets")), "{w:?}");
    p.dns.upstream = "8.8.8.8:53".parse().unwrap();
    assert!(warnings(&p).iter().any(|w| w.contains("port 53")));
}

#[test]
fn quic_desync_needs_a_strategy() {
    let mut p = Profile::default();
    p.quic.action = QuicAction::Desync;
    p.quic.strategy = StrategySpec::new("  ");
    assert_eq!(structure_err(&p).0, "quic.strategy");
}

#[test]
fn identity_checks() {
    let p = Profile {
        name: "bad name".into(),
        ..Profile::default()
    };
    assert!(matches!(
        p.validate_structure(),
        Err(ConfigError::InvalidName(_))
    ));
    let p = Profile {
        extends: Some("a/b".into()),
        ..Profile::default()
    };
    assert_eq!(structure_err(&p).0, "extends");
    let p = Profile {
        description: "two\nlines".into(),
        ..Profile::default()
    };
    assert_eq!(structure_err(&p).0, "description");
    let p = Profile {
        name: String::new(),
        ..Profile::default()
    };
    p.validate_structure().expect("an unnamed document is fine");
}

#[test]
fn pattern_checks() {
    let mut p = Profile::default();
    p.targets.domains = vec!["exa mple.com".into()];
    assert_eq!(structure_err(&p).0, "targets.domains[0]");
    let mut p = Profile::default();
    p.targets.exclude = vec![String::new()];
    assert_eq!(structure_err(&p).0, "targets.exclude[0]");
    let mut p = Profile::default();
    p.targets.lists = vec![" ".into()];
    assert_eq!(structure_err(&p).0, "targets.lists[0]");
    let mut p = Profile::default();
    p.tls.fallback.push(StrategySpec::new(""));
    assert!(structure_err(&p).0.starts_with("tls.fallback["));
    let mut p = Profile::default();
    p.anticheat.processes.push(r"C:\games\x.exe".into());
    assert!(structure_err(&p).0.starts_with("anticheat.processes["));
}

#[test]
fn warnings_for_suspicious_combinations() {
    let mut p = Profile::default();
    p.targets.all = true;
    assert!(
        warnings(&p)
            .iter()
            .any(|w| w.contains("targets.all") && w.contains("global"))
    );

    let mut p = Profile::default();
    p.auto.enabled = false;
    let w = warnings(&p);
    assert!(
        w.iter().any(|w| w.contains("tls.fallback is unused")),
        "{w:?}"
    );
    assert!(w.iter().any(|w| w.contains("auto.learn")), "{w:?}");

    let p = Profile {
        targets: Targets {
            all: false,
            lists: vec![],
            domains: vec![],
            exclude: vec![],
            auto_hostlist: false,
        },
        ..Profile::default()
    };
    assert!(warnings(&p).iter().any(|w| w.contains("no targets")));

    let mut p = Profile::default();
    p.scope.apps = vec!["chrome.exe".into()];
    assert!(warnings(&p).iter().any(|w| w.contains("ignored")));

    let mut p = Profile::default();
    p.voice.enabled = true;
    p.voice.discord = false;
    p.voice.stun = false;
    assert!(warnings(&p).iter().any(|w| w.contains("voice")));

    let mut p = Profile::default();
    p.anticheat.processes.clear();
    assert!(warnings(&p).iter().any(|w| w.contains("anticheat")));

    let mut p = Profile::default();
    p.tls.enabled = false;
    p.http.enabled = false;
    p.quic.action = QuicAction::Pass;
    assert!(warnings(&p).iter().any(|w| w.contains("does nothing")));
}

#[test]
fn structural_errors_win_before_strategy_parsing() {
    // validate() runs the structural checks first, so this must not reach
    // the strategy parser.
    let mut p = Profile::default();
    p.advanced.workers = 0;
    assert!(
        matches!(p.validate(), Err(ConfigError::Invalid { field, .. }) if field == "advanced.workers")
    );
}

#[test]
#[ignore = "needs fastdpi-desync"]
fn invalid_strategy_names_its_field() {
    let mut p = Profile::default();
    p.tls.fallback[1] = StrategySpec::new("splitt(1)");
    match p.validate() {
        Err(ConfigError::Invalid { field, message }) => {
            assert_eq!(field, "tls.fallback[1]");
            assert!(message.contains("splitt"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// store: loading and inheritance
// ---------------------------------------------------------------------------

#[test]
fn load_builtin() {
    let root = TempRoot::new("load-builtin");
    let p = root.store().load("turkey").unwrap();
    assert_eq!(p, builtin_profile("turkey"));
    assert!(
        matches!(root.store().load("missing"), Err(ConfigError::NotFound(n)) if n == "missing")
    );
    assert!(matches!(
        root.store().load("../etc"),
        Err(ConfigError::InvalidName(_))
    ));
}

#[test]
fn extends_deep_merges_tables_and_replaces_arrays() {
    let root = TempRoot::new("extends-merge");
    root.write_profile(
        "base",
        r#"
description = "base profile"
[targets]
lists = ["youtube", "twitter"]
domains = ["a.example"]
[tls]
strategy = "split(2)"
fallback = ["split(1)", "disorder(2)"]
[plugins]
enabled = ["one"]
[plugins.settings.one]
keep = 1
change = "base"
"#,
    );
    root.write_profile(
        "child",
        r#"
extends = "base"
[targets]
lists = ["discord"]
[tls]
fallback = ["disorder(1)"]
[plugins.settings.one]
change = "child"
added = true
[advanced]
workers = 4
"#,
    );
    let p = root.store().load("child").unwrap();
    assert_eq!(p.name, "child");
    assert_eq!(p.extends, None);
    assert_eq!(p.description, "base profile", "description is inherited");
    assert_eq!(p.targets.lists, ["discord"], "arrays replace");
    assert_eq!(p.targets.domains, ["a.example"], "sibling keys are kept");
    assert_eq!(p.tls.strategy.as_str(), "split(2)");
    assert_eq!(p.tls.fallback, vec![StrategySpec::new("disorder(1)")]);
    assert_eq!(p.tls.ports, PortSet::single(443));
    assert_eq!(p.plugins.enabled, ["one"]);
    let one = p.plugins.settings["one"].as_table().unwrap();
    assert_eq!(one["keep"].as_integer(), Some(1));
    assert_eq!(one["change"].as_str(), Some("child"));
    assert_eq!(one["added"].as_bool(), Some(true));
    assert_eq!(p.advanced.workers, 4);
}

#[test]
fn extends_builtin_base_and_partial_http() {
    let root = TempRoot::new("extends-builtin");
    root.write_profile(
        "mine",
        "extends = \"turkey\"\n[http]\nstrategy = \"split(1)\"\n",
    );
    let p = root.store().load("mine").unwrap();
    let turkey = builtin_profile("turkey");
    assert_eq!(p.dns, turkey.dns);
    assert_eq!(p.tls, turkey.tls);
    assert_eq!(p.http.strategy.as_str(), "split(1)");
    assert_eq!(p.http.ports, PortSet::single(80));
    assert_eq!(p.http.fallback, turkey.http.fallback);
    assert_eq!(p.description, turkey.description);
    assert_eq!(p.name, "mine");
}

#[test]
fn user_override_extending_its_builtin() {
    let root = TempRoot::new("override");
    root.write_profile(
        "default",
        "extends = \"default\"\n[advanced]\nworkers = 3\n",
    );
    let p = root.store().load("default").unwrap();
    assert_eq!(p.advanced.workers, 3);
    assert_eq!(p.tls, Profile::default().tls);
    assert_eq!(p.name, "default");
}

#[test]
fn self_extension_without_builtin_is_a_cycle() {
    let root = TempRoot::new("self-cycle");
    root.write_profile("loop", "extends = \"loop\"\n");
    assert!(matches!(root.store().load("loop"), Err(ConfigError::Cycle(c)) if c == "loop -> loop"));
}

#[test]
fn extends_cycles_are_detected() {
    let root = TempRoot::new("cycle");
    root.write_profile("a", "extends = \"b\"\n");
    root.write_profile("b", "extends = \"c\"\n");
    root.write_profile("c", "extends = \"a\"\n");
    match root.store().load("a") {
        Err(ConfigError::Cycle(chain)) => assert_eq!(chain, "a -> b -> c -> a"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn extends_depth_is_limited() {
    let root = TempRoot::new("depth");
    // p0 extends p1 ... p(n-1) extends default (built-in).
    let make_chain = |hops: usize| {
        for i in 0..hops {
            let base = if i + 1 == hops {
                "default".to_owned()
            } else {
                format!("p{}", i + 1)
            };
            root.write_profile(&format!("p{i}"), &format!("extends = \"{base}\"\n"));
        }
    };
    make_chain(MAX_EXTENDS_DEPTH);
    let p = root.store().load("p0").unwrap();
    assert_eq!(p.tls, Profile::default().tls);

    make_chain(MAX_EXTENDS_DEPTH + 1);
    match root.store().load("p0") {
        Err(ConfigError::Invalid { field, message }) => {
            assert_eq!(field, "extends");
            assert!(message.contains("deeper"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn missing_or_invalid_base_is_reported() {
    let root = TempRoot::new("missing-base");
    root.write_profile("orphan", "extends = \"nowhere\"\n");
    match root.store().load("orphan") {
        Err(ConfigError::Invalid { field, message }) => {
            assert_eq!(field, "extends");
            assert!(message.contains("nowhere"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    root.write_profile("weird", "extends = \"a b\"\n");
    assert!(
        matches!(root.store().load("weird"), Err(ConfigError::Invalid { field, .. }) if field == "extends")
    );
}

#[test]
fn typo_in_a_base_is_reported_with_its_origin() {
    let root = TempRoot::new("typo-base");
    let base = root.write_profile("base", "[tls]\nstrateg = \"split(1)\"\n");
    root.write_profile("child", "extends = \"base\"\n");
    match root.store().load("child") {
        Err(ConfigError::Parse { origin, message }) => {
            assert_eq!(origin, base.display().to_string());
            assert!(message.contains("strateg"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn load_file_resolves_against_the_store() {
    let root = TempRoot::new("load-file");
    root.write_profile("base", "[advanced]\nworkers = 5\n");
    let external = root.dir.join("elsewhere");
    std::fs::create_dir_all(&external).unwrap();
    let file = external.join("my custom.toml");
    std::fs::write(&file, "extends = \"base\"\n[auto]\nwindow = 60\n").unwrap();
    let p = root.store().load_file(&file).unwrap();
    assert_eq!(p.name, "my-custom", "stem made into a valid name");
    assert_eq!(p.advanced.workers, 5);
    assert_eq!(p.auto.window, 60);
    assert_eq!(p.extends, None);
    p.validate_structure().unwrap();

    let named = external.join("x.toml");
    std::fs::write(&named, "name = \"named\"\nextends = \"turkey\"\n").unwrap();
    let p = root.store().load_file(&named).unwrap();
    assert_eq!(p.name, "named");
    assert_eq!(p.dns.mode, DnsMode::Redirect);

    assert!(matches!(
        root.store().load_file(&external.join("nope.toml")),
        Err(ConfigError::Io { .. })
    ));
}

#[test]
fn source_text_prefers_user_files() {
    let root = TempRoot::new("source");
    let store = root.store();
    assert_eq!(
        store.source_text("turkey").unwrap(),
        builtin::get("turkey").unwrap()
    );
    root.write_profile("turkey", "# mine\n");
    assert_eq!(store.source_text("turkey").unwrap(), "# mine\n");
    assert!(matches!(
        store.source_text("nope"),
        Err(ConfigError::NotFound(_))
    ));
    assert!(matches!(
        store.source_text("a b"),
        Err(ConfigError::InvalidName(_))
    ));
}

// ---------------------------------------------------------------------------
// store: listing and persistence
// ---------------------------------------------------------------------------

#[test]
fn list_merges_builtins_and_user_files() {
    let root = TempRoot::new("list");
    let store = root.store();

    let entries = store.list();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        builtin::names().collect::<Vec<_>>(),
        "no user dir: built-ins only"
    );
    assert!(
        entries
            .iter()
            .all(|e| e.source == ProfileSource::Builtin && e.error.is_none())
    );
    assert!(entries.iter().all(|e| !e.description.is_empty()));

    let mine = root.write_profile("mine", "extends = \"turkey\"\n");
    let over = root.write_profile("default", "description = \"my default\"\n");
    let broken = root.write_profile("broken", "[tls\n");
    std::fs::write(root.dir.join("profiles").join("notes.txt"), "ignored").unwrap();

    let entries = store.list();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "sorted by name");
    assert_eq!(
        names.iter().filter(|n| **n == "default").count(),
        1,
        "override shadows built-in"
    );

    let find = |n: &str| {
        entries
            .iter()
            .find(|e| e.name == n)
            .unwrap_or_else(|| panic!("{n} not listed"))
    };
    assert_eq!(find("mine").source, ProfileSource::User(mine));
    assert_eq!(
        find("mine").description,
        builtin_profile("turkey").description,
        "inherited description"
    );
    assert_eq!(find("default").source, ProfileSource::UserOverride(over));
    assert_eq!(find("default").description, "my default");
    assert_eq!(find("broken").source, ProfileSource::User(broken));
    assert!(find("broken").error.is_some());
    assert_eq!(find("turkey").source, ProfileSource::Builtin);
    assert!(!names.contains(&"notes"));
}

#[test]
fn create_writes_a_loadable_template() {
    let root = TempRoot::new("create");
    let store = root.store();
    let path = store.create("work", "turkey", "Work laptop").unwrap();
    assert_eq!(path, Paths::with_root(&root.dir).profile_file("work"));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("extends = \"turkey\""), "{text}");
    for section in [
        "scope",
        "targets",
        "tls",
        "http",
        "quic",
        "voice",
        "dns",
        "auto",
        "anticheat",
        "plugins",
        "advanced",
    ] {
        assert!(
            text.contains(&format!("# [{section}]")),
            "template lacks a [{section}] example"
        );
    }
    assert!(store.exists("work"));

    let p = store.load("work").unwrap();
    assert_eq!(p.description, "Work laptop");
    let base = store.load("turkey").unwrap();
    assert_eq!(
        Profile {
            name: base.name.clone(),
            description: base.description.clone(),
            ..p
        },
        base
    );

    // Refusals.
    assert!(
        matches!(store.create("work", "default", ""), Err(ConfigError::Invalid { field, .. }) if field == "name")
    );
    assert!(
        matches!(store.create("default", "default", ""), Err(ConfigError::Invalid { field, .. }) if field == "name")
    );
    assert!(matches!(
        store.create("bad name", "default", ""),
        Err(ConfigError::InvalidName(_))
    ));
    assert!(matches!(
        store.create("x", "bad base", ""),
        Err(ConfigError::InvalidName(_))
    ));
    assert!(matches!(
        store.create("x", "missing", ""),
        Err(ConfigError::NotFound(_))
    ));
    assert!(!store.exists("x"));
}

#[test]
fn delete_rules() {
    let root = TempRoot::new("delete");
    let store = root.store();
    store.create("tmp", "default", "temporary").unwrap();
    store.delete("tmp").unwrap();
    assert!(!store.exists("tmp"));
    assert!(matches!(store.delete("tmp"), Err(ConfigError::NotFound(_))));
    assert!(
        matches!(store.delete("default"), Err(ConfigError::BuiltinReadOnly(n)) if n == "default")
    );
    assert!(matches!(
        store.delete("a/b"),
        Err(ConfigError::InvalidName(_))
    ));

    // Deleting an override reveals the built-in again.
    root.write_profile("turkey", "description = \"mine\"\n");
    assert!(store.is_user("turkey"));
    store.delete("turkey").unwrap();
    assert!(store.exists("turkey") && !store.is_user("turkey"));
    assert_eq!(store.load("turkey").unwrap(), builtin_profile("turkey"));
}

#[test]
fn save_refusals_happen_before_strategy_parsing() {
    let root = TempRoot::new("save-refuse");
    let store = root.store();
    let builtin_named = Profile::default();
    assert!(
        matches!(store.save(&builtin_named), Err(ConfigError::BuiltinReadOnly(n)) if n == "default")
    );
    let bad_name = Profile {
        name: "bad name".into(),
        ..Profile::default()
    };
    assert!(matches!(
        store.save(&bad_name),
        Err(ConfigError::InvalidName(_))
    ));
    let mut invalid = Profile {
        name: "mine".into(),
        ..Profile::default()
    };
    invalid.advanced.workers = 99;
    assert!(matches!(
        store.save(&invalid),
        Err(ConfigError::Invalid { .. })
    ));
    assert!(!store.exists("mine"), "nothing written on failure");
}

#[test]
fn written_profiles_round_trip_through_the_store() {
    let root = TempRoot::new("save-roundtrip");
    let store = root.store();
    let mut p = builtin_profile("game-safe");
    p.name = "gaming".into();
    p.description = "My gaming setup".into();
    p.advanced.workers = 3;
    let path = store.save_unvalidated(&p).unwrap();
    assert!(path.is_file());
    assert_eq!(store.load("gaming").unwrap(), p);
    // Overwrite in place.
    p.advanced.workers = 4;
    store.save_unvalidated(&p).unwrap();
    assert_eq!(store.load("gaming").unwrap().advanced.workers, 4);
    let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftovers, ["gaming.toml"], "no temp files left");
}

#[test]
#[ignore = "needs fastdpi-desync"]
fn save_validates_and_writes() {
    let root = TempRoot::new("save");
    let store = root.store();
    let p = Profile {
        name: "mine".into(),
        description: "x".into(),
        ..builtin_profile("turkey")
    };
    let path = store.save(&p).unwrap();
    assert!(path.is_file());
    assert_eq!(store.load("mine").unwrap(), p);
    // An existing override of a built-in may be saved.
    root.write_profile("turkey", "\n");
    store.save(&builtin_profile("turkey")).unwrap();
}

// ---------------------------------------------------------------------------
// GeneralConfig
// ---------------------------------------------------------------------------

#[test]
fn general_config_missing_file_gives_defaults() {
    let root = TempRoot::new("general-missing");
    let cfg = GeneralConfig::load(&root.dir.join("config.toml")).unwrap();
    assert_eq!(cfg, GeneralConfig::default());
}

#[test]
fn general_config_round_trip() {
    let root = TempRoot::new("general-roundtrip");
    let path = Paths::with_root(root.dir.join("nested")).config_file();
    let cfg = GeneralConfig {
        default_profile: "turkey".into(),
        hotkey: Some("ctrl+alt+f12".into()),
        log_level: "fastdpi_engine=debug".into(),
        log_to_file: false,
    };
    cfg.save(&path).unwrap();
    assert_eq!(GeneralConfig::load(&path).unwrap(), cfg);
    let defaults = GeneralConfig::default();
    defaults.save(&path).unwrap();
    assert_eq!(GeneralConfig::load(&path).unwrap(), defaults);
}

#[test]
fn general_config_errors() {
    let root = TempRoot::new("general-errors");
    let path = root.dir.join("config.toml");
    std::fs::write(&path, "defualt-profile = \"x\"\n").unwrap();
    match GeneralConfig::load(&path) {
        Err(ConfigError::Parse { message, .. }) => {
            assert!(message.contains("defualt-profile"), "{message}")
        }
        other => panic!("{other:?}"),
    }
    std::fs::write(&path, "default-profile = \"../x\"\n").unwrap();
    assert!(
        matches!(GeneralConfig::load(&path), Err(ConfigError::Invalid { field, .. }) if field == "default-profile")
    );
    std::fs::write(&path, "log-level = \"warn\"\n").unwrap();
    let cfg = GeneralConfig::load(&path).unwrap();
    assert_eq!(
        cfg,
        GeneralConfig {
            log_level: "warn".into(),
            ..GeneralConfig::default()
        }
    );
    let bad = GeneralConfig {
        log_level: String::new(),
        ..GeneralConfig::default()
    };
    assert!(bad.save(&path).is_err());
}

use fastdpi_config::*;
use std::path::PathBuf;

/// Fresh directory per test under the system temp dir.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fastdpi-config-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn store(&self) -> ProfileStore {
        ProfileStore::new(Paths::with_root(&self.0))
    }
    fn write_profile(&self, name: &str, text: &str) {
        let dir = self.0.join("profiles");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.toml")), text).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn default_toml_matches_profile_default() {
    let parsed = parse_profile(builtin::get("default").unwrap(), "default.toml").unwrap();
    assert_eq!(parsed, Profile::default());
    assert_eq!(Profile::default().validate().unwrap(), Vec::<String>::new());
}

#[test]
fn every_builtin_loads_and_validates() {
    let root = TempRoot::new("builtins");
    let store = root.store();
    let names: Vec<&str> = builtin::profiles().iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ["aggressive", "browsers", "default", "discord", "game-safe", "minimal", "turkey", "universal"]);
    for name in names {
        let profile = store.load(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(profile.name, name);
        assert_eq!(profile.extends, None);
        assert!(!profile.description.is_empty());
        for (field, spec) in profile.strategies() {
            spec.parse().unwrap_or_else(|e| panic!("{name} {field}: {e}"));
        }
        // Round trip through TOML.
        let again = parse_profile(&profile.to_toml(), name).unwrap();
        assert_eq!(again, profile, "{name}");
    }
}

#[test]
fn builtin_profiles_have_their_documented_character() {
    let store = TempRoot::new("character").store();
    let turkey = store.load("turkey").unwrap();
    assert_eq!(turkey.dns.mode, DnsMode::Redirect);
    assert_eq!(turkey.dns.upstream, "77.88.8.8:1253".parse().unwrap());
    assert!(turkey.targets.lists.iter().any(|l| l == "tr-blocked"));
    // Field tests: the MD5-signed fake opened the listed sites, but alone it
    // breaks Windows servers that are not blocked. Hosts auto mode lists on
    // its own use [tls]: a TTL-limited MD5 fake first, the MD5-only fake
    // only after two levels failed. The listed sites keep it first through
    // their rule (see tests/rules.rs).
    assert!(turkey.targets.auto_hostlist);
    assert_eq!(turkey.tls.strategy.as_str(), "fake(ttl=auto, fooling=md5sig) split(1)");
    assert_eq!(turkey.tls.fallback[0].as_str(), "fake(ttl=auto) disorder(2)");
    assert_eq!(turkey.tls.fallback[1].as_str(), "fake(fooling=md5sig) split(1)");
    // The Turkish DPI ignored badseq/badsum fakes: they only come at the end.
    let chain: Vec<&str> = turkey.tls.fallback.iter().map(|s| s.as_str()).collect();
    let first_bad = chain.iter().position(|s| s.contains("badseq") || s.contains("badsum")).unwrap();
    assert!(chain[first_bad..].iter().all(|s| s.contains("badseq") || s.contains("badsum")), "{chain:?}");
    assert!(first_bad >= 4, "{chain:?}");
    // Inherited from default.
    assert_eq!(turkey.quic.action, QuicAction::Block);
    assert!(turkey.anticheat.processes.iter().any(|p| p == "EasyAntiCheat.exe"));

    let minimal = store.load("minimal").unwrap();
    assert!(
        minimal
            .strategies()
            .iter()
            .filter(|(f, _)| f.starts_with("tls") || f.starts_with("http"))
            .all(|(_, s)| !s.parse().unwrap().uses_fakes())
    );
    assert_eq!(minimal.quic.action, QuicAction::Pass);

    let game_safe = store.load("game-safe").unwrap();
    assert_eq!(game_safe.scope.mode, ScopeMode::Apps);
    assert!(game_safe.anticheat.unload_driver);

    let discord = store.load("discord").unwrap();
    assert!(discord.voice.enabled);
    assert_eq!(discord.scope.mode, ScopeMode::Apps);

    let universal = store.load("universal").unwrap();
    assert!(universal.targets.all);
    assert_eq!(universal.scope.mode, ScopeMode::Global);
    assert_eq!(universal.dns.mode, DnsMode::Redirect);
    assert!(!universal.dns.only_targets, "every query: a hijacked answer defeats every strategy");
    assert!(universal.auto.enabled);
    // Field test: an MD5-signed fake alone broke Windows servers that were not
    // blocked, so the first level, which every site gets, also limits its TTL,
    // and so does the second, where a host that only timed out (a slow
    // server) goes; the MD5-only fake comes third.
    assert_eq!(universal.tls.strategy.as_str(), "fake(ttl=auto, fooling=md5sig) split(1)");
    assert_eq!(universal.tls.fallback[0].as_str(), "fake(ttl=auto) disorder(2)");
    assert_eq!(universal.tls.fallback[1].as_str(), "fake(fooling=md5sig) split(1)");
    assert!(universal.tls.fallback.len() >= 5);
    assert_eq!(universal.anticheat.mode, AntiCheatMode::Pause);
    // Known services on Linux front ends start on the MD5-only fake, which
    // cannot reach their servers; every other site starts TTL-limited.
    let known = universal.rules.iter().find(|r| r.name == "known").unwrap();
    assert_eq!(known.lists, ["tr-blocked", "common"]);
    assert_eq!(known.tls.as_ref().unwrap().strategy.as_str(), "fake(fooling=md5sig) split(1)");

    let aggressive = store.load("aggressive").unwrap();
    assert!(aggressive.targets.all);
    assert_eq!(aggressive.scope.mode, ScopeMode::Global);
}

/// Built-in profiles that target every site on purpose do not warn about
/// it (`targets.all-intended`), nor do profiles extending them; a profile
/// that sets `all` itself does, until it says it is intended.
#[test]
fn targeting_everything_warns_unless_intended() {
    let root = TempRoot::new("all-intended");
    let store = root.store();
    let warns = |name: &str| {
        let profile = store.load(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        profile.validate().unwrap().iter().any(|w| w.contains("targets.all with global scope"))
    };
    for (name, _) in builtin::profiles() {
        assert!(!warns(name), "{name}");
    }
    assert!(store.load("universal").unwrap().targets.all_intended);
    assert!(store.load("aggressive").unwrap().targets.all_intended);

    root.write_profile("mine", "extends = \"default\"\n[targets]\nall = true\n");
    assert!(warns("mine"));
    let warning = store.load("mine").unwrap().validate().unwrap().join("; ");
    assert!(warning.contains("targets.all-intended = true"), "says how to silence it: {warning}");
    root.write_profile("acknowledged", "extends = \"default\"\n[targets]\nall = true\nall-intended = true\n");
    assert!(!warns("acknowledged"));
    root.write_profile("my-universal", "extends = \"universal\"\n[tls]\nstrategy = \"split(1)\"\n");
    assert!(!warns("my-universal"), "inherited from the built-in");
    root.write_profile(
        "apps-only",
        "extends = \"default\"\n[targets]\nall = true\n[scope]\nmode = \"apps\"\napps = [\"chrome.exe\"]\n",
    );
    assert!(!warns("apps-only"), "not every application");
}

#[test]
fn inheritance_merges_tables_and_replaces_arrays() {
    let root = TempRoot::new("inherit");
    root.write_profile(
        "base1",
        r#"
        extends = "default"
        description = "base"
        [tls]
        fallback = ["split(1)"]
        [targets]
        domains = ["a.example"]
        "#,
    );
    root.write_profile(
        "child",
        r#"
        extends = "base1"
        [targets]
        lists = ["youtube"]
        [advanced]
        workers = 4
        "#,
    );
    let child = root.store().load("child").unwrap();
    assert_eq!(child.name, "child");
    assert_eq!(child.description, "base", "inherited");
    assert_eq!(child.targets.lists, ["youtube"]);
    assert_eq!(child.targets.domains, ["a.example"]);
    assert_eq!(child.tls.fallback, [StrategySpec::from("split(1)")]);
    assert_eq!(child.tls.strategy, TcpRule::default().strategy);
    assert_eq!(child.advanced.workers, 4);
    assert_eq!(child.advanced.queue_length, 8192);
}

#[test]
fn user_file_overrides_builtin() {
    let root = TempRoot::new("override");
    root.write_profile("minimal", "description = \"mine\"\n[tls]\nstrategy = \"split(3)\"\n");
    let store = root.store();
    let minimal = store.load("minimal").unwrap();
    assert_eq!(minimal.description, "mine");
    assert_eq!(minimal.tls.strategy.as_str(), "split(3)");
    // No `extends`: everything else comes from the default profile.
    assert_eq!(minimal.quic.action, QuicAction::Block);
    assert_eq!(minimal.tls.fallback, TcpRule::default().fallback);
    let entry = store.list().into_iter().find(|e| e.name == "minimal").unwrap();
    assert!(matches!(entry.source, ProfileSource::UserOverride(_)));
    store.delete("minimal").unwrap();
    assert_eq!(store.load("minimal").unwrap().tls.strategy.as_str(), "split(1)");
}

#[test]
fn partial_tables_without_extends_get_the_default_profile() {
    let defaults = Profile::default();
    // An HTTP strategy alone keeps HTTP on port 80, with the HTTP chain:
    // filling the rest of [http] from the TLS defaults moved it to 443.
    let http = parse_profile("[http]\nstrategy = \"split(2)\"\n", "http.toml").unwrap();
    assert_eq!(http.http.strategy.as_str(), "split(2)");
    assert_eq!(http.http.ports, defaults.http.ports);
    assert_eq!(http.http.fallback, defaults.http.fallback);
    assert_eq!(http.tls, defaults.tls);
    assert_eq!(http.validate().unwrap(), Vec::<String>::new());
    // Any partial table: [targets] keeps the default profile's lists.
    let targets = parse_profile("[targets]\ndomains = [\"a.example\"]\n", "targets.toml").unwrap();
    assert_eq!(targets.targets.lists, defaults.targets.lists);
    assert_eq!(targets.targets.domains, ["a.example"]);

    // The same for a user file loaded from the store.
    let root = TempRoot::new("partial");
    root.write_profile("mine", "[http]\nstrategy = \"split(2)\"\n[advanced]\nworkers = 4\n");
    let mine = root.store().load("mine").unwrap();
    assert_eq!(mine.http.ports, defaults.http.ports);
    assert_eq!(mine.http.fallback, defaults.http.fallback);
    assert_eq!(mine.advanced.workers, 4);
    assert_eq!(mine.advanced.queue_length, defaults.advanced.queue_length);

    // Errors still point into the text.
    let err = parse_profile("[http]\nstrategyy = \"split(2)\"\n", "typo.toml").unwrap_err().to_string();
    assert!(err.contains("strategyy") && err.contains("at byte"), "{err}");
}

#[test]
fn cycles_and_missing_bases() {
    let root = TempRoot::new("cycles");
    root.write_profile("a", "extends = \"b\"");
    root.write_profile("b", "extends = \"a\"");
    root.write_profile("self", "extends = \"self\"");
    root.write_profile("orphan", "extends = \"nope\"");
    let store = root.store();
    match store.load("a") {
        Err(ConfigError::Cycle(chain)) => assert_eq!(chain, "a -> b -> a"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(store.load("self"), Err(ConfigError::Cycle(_))));
    match store.load("orphan") {
        Err(ConfigError::Invalid { field, message }) => {
            assert_eq!(field, "extends");
            assert!(message.contains("'nope'"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(store.load("missing"), Err(ConfigError::NotFound(_))));
    assert!(matches!(store.load("../etc"), Err(ConfigError::InvalidName(_))));
}

/// The engine reads list files with administrator rights (as SYSTEM for
/// the service): a reference must not lead it to another computer, which
/// would get its credentials (NTLM), nor to a device or outside `lists\`.
#[test]
fn list_references_stay_on_local_files() {
    let refused = [
        r"\\attacker\share\list.txt",
        "//attacker/share/list.txt",
        r"\\?\UNC\attacker\share\list.txt",
        r"\\?\C:\lists\x.txt",
        r"\\.\pipe\x",
        r"\??\C:\x.txt",
        "../profiles/default.toml",
        "sub/../../x",
        "mine.txt:hidden",
        "con",
        "sub/NUL.txt",
        "line\nbreak",
    ];
    for reference in refused {
        assert!(check_list_reference(reference).is_err(), "{reference}");
        for (field, edit) in [
            (
                "targets.lists[0]",
                (|p: &mut Profile, r: &str| p.targets.lists = vec![r.into()]) as fn(&mut Profile, &str),
            ),
            ("targets.ip-lists[0]", |p, r| p.targets.ip_lists = vec![r.into()]),
            ("rules[0].lists[0]", |p, r| p.rules = vec![HostRule { lists: vec![r.into()], ..HostRule::default() }]),
            ("rules[0].ip-lists[0]", |p, r| {
                p.rules = vec![HostRule { ip_lists: vec![r.into()], ..HostRule::default() }]
            }),
        ] {
            let mut profile = Profile::default();
            edit(&mut profile, reference);
            match profile.validate() {
                Err(ConfigError::Invalid { field: got, message }) => {
                    assert_eq!(got, field, "{reference}");
                    assert!(message.contains(reference), "{message}");
                }
                other => panic!("{reference}: {other:?}"),
            }
        }
    }
    let message = check_list_reference(r"\\attacker\share\x.txt").unwrap_err();
    assert!(message.contains("network"), "{message}");
    for fine in ["discord", "mine", "mine.lst", "sub/mine", r"sub\mine.txt", "my-list_2"] {
        assert_eq!(check_list_reference(fine), Ok(()), "{fine}");
    }
    #[cfg(windows)]
    {
        assert_eq!(check_list_reference(r"C:\lists\mine.txt"), Ok(()));
        assert_eq!(check_list_reference("D:/lists/mine.txt"), Ok(()));
        // Relative to a drive's current folder, or to the current drive.
        assert!(check_list_reference("C:mine.txt").is_err());
        assert!(check_list_reference(r"\lists\mine.txt").is_err());
    }
    #[cfg(not(windows))]
    assert_eq!(check_list_reference("/etc/fastdpi/mine.txt"), Ok(()));
}

/// `<name>.toml` with a device name opens the device, not a file: `NUL`
/// reads as empty, `COM1` is a serial port.
#[test]
fn windows_device_names_are_not_names() {
    for device in
        ["CON", "con", "Prn", "AUX", "nul", "COM1", "com9", "COM0", "LPT1", "lpt9", "CONIN$", "conout$", "COM¹", "LPT³"]
    {
        assert!(is_reserved_device_name(device), "{device}");
        assert!(!is_valid_name(device), "{device}");
    }
    // With an extension, or spaces before it, too.
    for device in ["nul.toml", "CON.txt", "aux.tar.gz", "com1 .lua", "NUL "] {
        assert!(is_reserved_device_name(device), "{device}");
    }
    for fine in ["console", "nul1", "com10", "lpt", "com", "com-1", "auxiliary", "default", "my_con", "x.con"] {
        assert!(!is_reserved_device_name(fine), "{fine}");
    }
    for fine in ["console", "nul1", "com10", "auxiliary", "default"] {
        assert!(is_valid_name(fine), "{fine}");
    }

    let root = TempRoot::new("device-names");
    let store = root.store();
    for name in ["con", "NUL", "com1", "lpt2"] {
        assert!(matches!(store.load(name), Err(ConfigError::InvalidName(_))), "{name}");
        assert!(!store.exists(name), "{name}");
        let message = ConfigError::InvalidName(name.into()).to_string();
        assert!(message.contains("device name"), "{message}");
    }
    let mut profile = Profile { name: "nul".into(), ..Profile::default() };
    assert!(matches!(profile.validate(), Err(ConfigError::InvalidName(_))));
    profile.name = "mine".into();
    profile.plugins.enabled = vec!["aux".into()];
    match profile.validate() {
        Err(ConfigError::Invalid { field, .. }) => assert_eq!(field, "plugins.enabled[0]"),
        other => panic!("{other:?}"),
    }
    // Rule names never become file names.
    profile.plugins.enabled.clear();
    profile.rules = vec![HostRule { name: "aux".into(), domains: vec!["example.com".into()], ..HostRule::default() }];
    profile.validate().unwrap();
}

#[test]
fn errors_are_reported_with_context() {
    let root = TempRoot::new("errors");
    root.write_profile("typo", "[tls]\nstrategyy = \"split(1)\"\n");
    root.write_profile("badstrategy", "[tls]\nfallback = [\"split(1)\", \"bogus\"]\n");
    root.write_profile("badports", "[http]\nports = \"80-\"\n");
    root.write_profile("notoml", "this is = = not toml");
    let store = root.store();

    let typo = store.load("typo").unwrap_err().to_string();
    assert!(typo.contains("strategyy"), "{typo}");
    assert!(!typo.contains('\n'), "single line: {typo}");

    match store.load("badstrategy") {
        Err(ConfigError::Invalid { field, .. }) => assert_eq!(field, "tls.fallback[1]"),
        other => panic!("{other:?}"),
    }
    assert!(store.load("badports").unwrap_err().to_string().contains("invalid port"));
    assert!(matches!(store.load("notoml"), Err(ConfigError::Parse { .. })));

    // Broken profiles are still listed, with their error.
    let entries = store.list();
    for name in ["typo", "badstrategy", "badports", "notoml"] {
        let entry = entries.iter().find(|e| e.name == name).unwrap();
        assert!(entry.error.is_some(), "{name}");
        assert!(matches!(entry.source, ProfileSource::User(_)));
    }
    assert!(entries.iter().filter(|e| matches!(e.source, ProfileSource::Builtin)).all(|e| e.error.is_none()));
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
}

#[test]
fn create_save_delete() {
    let root = TempRoot::new("crud");
    let store = root.store();

    let path = store.create("work", "turkey", "Office \"network\"").unwrap();
    assert!(path.ends_with("profiles/work.toml") || path.ends_with("profiles\\work.toml"));
    let created = store.load("work").unwrap();
    assert_eq!(created.description, "Office \"network\"");
    assert_eq!(created.dns.mode, DnsMode::Redirect, "inherits turkey");
    assert!(store.source_text("work").unwrap().contains("# [scope]"));
    assert!(store.create("work", "default", "again").is_err());
    assert!(matches!(store.create("default", "default", ""), Err(ConfigError::BuiltinReadOnly(_))));
    assert!(store.create("x", "missing-base", "").is_err());

    let mut profile = created.clone();
    profile.tls.strategy = "split(2)".into();
    store.save(&profile).unwrap();
    assert_eq!(store.load("work").unwrap().tls.strategy.as_str(), "split(2)");

    let mut invalid = profile.clone();
    invalid.advanced.workers = 0;
    assert!(store.save(&invalid).is_err());
    assert_eq!(store.load("work").unwrap(), profile, "a failed save leaves the file alone");

    let mut builtin_named = profile.clone();
    builtin_named.name = "turkey".into();
    assert!(matches!(store.save(&builtin_named), Err(ConfigError::BuiltinReadOnly(_))));

    assert!(store.exists("work"));
    store.delete("work").unwrap();
    assert!(!store.exists("work"));
    assert!(matches!(store.delete("work"), Err(ConfigError::NotFound(_))));
    assert!(matches!(store.delete("default"), Err(ConfigError::BuiltinReadOnly(_))));
    let leftovers: Vec<_> = std::fs::read_dir(root.0.join("profiles")).unwrap().collect();
    assert!(leftovers.is_empty(), "no temp files left behind");
}

#[test]
fn load_file_outside_the_store() {
    let root = TempRoot::new("file");
    let path = root.0.join("custom-profile.toml");
    std::fs::write(&path, "extends = \"minimal\"\n[quic]\naction = \"desync\"\n").unwrap();
    let profile = root.store().load_file(&path).unwrap();
    assert_eq!(profile.name, "custom-profile");
    assert_eq!(profile.quic.action, QuicAction::Desync);
    assert_eq!(profile.tls.strategy.as_str(), "split(1)");
}

#[test]
fn validation_rules() {
    let check = |edit: &dyn Fn(&mut Profile)| {
        let mut p = Profile::default();
        edit(&mut p);
        p.validate()
    };
    let field = |r: Result<Vec<String>, ConfigError>| match r {
        Err(ConfigError::Invalid { field, .. }) => field,
        other => panic!("{other:?}"),
    };
    assert_eq!(field(check(&|p| p.tls.strategy = "nonsense".into())), "tls.strategy");
    assert_eq!(field(check(&|p| p.quic.strategy = "split(".into())), "quic.strategy");
    assert_eq!(field(check(&|p| p.tls.ports = PortSet::default())), "tls.ports");
    assert!(
        check(&|p| {
            p.tls.ports = PortSet::default();
            p.tls.enabled = false;
        })
        .is_ok()
    );
    assert_eq!(field(check(&|p| p.scope.apps = vec!["C:\\x\\chrome.exe".into()])), "scope.apps[0]");
    assert_eq!(field(check(&|p| p.scope.apps = vec!["ch*rome".into()])), "scope.apps[0]");
    assert_eq!(field(check(&|p| p.scope.mode = ScopeMode::Apps)), "scope.apps");
    assert_eq!(field(check(&|p| p.advanced.workers = 17)), "advanced.workers");
    assert_eq!(field(check(&|p| p.advanced.queue_length = 10)), "advanced.queue-length");
    assert_eq!(field(check(&|p| p.advanced.fallback_ttl = 0)), "advanced.fallback-ttl");
    assert_eq!(field(check(&|p| p.auto.fail_threshold = 0)), "auto.fail-threshold");
    assert_eq!(field(check(&|p| p.auto.dwell = 601)), "auto.dwell");
    assert_eq!(field(check(&|p| p.auto.decay_after = 10)), "auto.decay-after");
    assert_eq!(field(check(&|p| p.auto.hostlist_expire = 40_000_000)), "auto.hostlist-expire");
    assert_eq!(field(check(&|p| p.auto.forget_after = 59)), "auto.forget-after");
    assert_eq!(field(check(&|p| p.auto.decay_successes = 0)), "auto.decay-successes");
    assert_eq!(field(check(&|p| p.auto.success_bytes = 100)), "auto.success-bytes");
    assert_eq!(field(check(&|p| p.auto.success_bytes = 32 * 1024 * 1024)), "auto.success-bytes");
    assert!(
        check(&|p| {
            p.auto.decay_after = 0;
            p.auto.hostlist_expire = 0;
            p.auto.forget_after = 0;
        })
        .is_ok(),
        "0 turns the learning periods off"
    );
    assert_eq!(field(check(&|p| p.plugins.enabled = vec!["bad name".into()])), "plugins.enabled[0]");
    assert_eq!(field(check(&|p| p.targets.domains = vec!["a b".into()])), "targets.domains[0]");
    assert_eq!(
        field(check(&|p| p.targets.ips = vec!["203.0.113.0/24".into(), "203.0.113.0/33".into()])),
        "targets.ips[1]"
    );
    assert_eq!(field(check(&|p| p.targets.ip_lists = vec![" ".into()])), "targets.ip-lists[0]");
    assert!(check(&|p| p.targets.ips = vec!["2001:db8::/32".into(), "10.0.0.1-10.0.0.9".into()]).is_ok());
    assert_eq!(
        field(check(&|p| {
            p.dns.mode = DnsMode::Redirect;
            p.dns.upstream = "0.0.0.0:53".parse().unwrap();
        })),
        "dns.upstream"
    );
    assert_eq!(field(check(&|p| p.dns.upstream_v6 = Some("1.1.1.1:53".parse().unwrap()))), "dns.upstream-v6");
    assert!(matches!(check(&|p| p.name = "bad/name".into()), Err(ConfigError::InvalidName(_))));

    let warnings = check(&|p| {
        p.scope.apps = vec!["chrome".into()];
        p.targets.all = true;
    })
    .unwrap();
    assert!(warnings.iter().any(|w| w.contains("chrome.exe")), "{warnings:?}");
    assert!(warnings.iter().any(|w| w.contains("targets.all")), "{warnings:?}");
    let warnings = check(&|p| {
        p.targets = Targets { lists: vec![], auto_hostlist: false, ..Targets::default() };
    })
    .unwrap();
    assert!(warnings.iter().any(|w| w.contains("no targets")));
    let warnings = check(&|p| {
        p.targets =
            Targets { lists: vec![], auto_hostlist: false, ips: vec!["203.0.113.7".into()], ..Targets::default() };
    })
    .unwrap();
    assert!(!warnings.iter().any(|w| w.contains("no targets")), "an IP set is a target");

    let warnings = check(&|p| p.http.ports = "80, 443-444".parse().unwrap()).unwrap();
    assert!(warnings.iter().any(|w| w.contains("tls.ports and http.ports share 443")), "{warnings:?}");
    let warnings = check(&|p| {
        p.http.ports = "443".parse().unwrap();
        p.http.enabled = false;
    })
    .unwrap();
    assert!(!warnings.iter().any(|w| w.contains("share")), "a disabled rule diverts nothing: {warnings:?}");
}

#[test]
fn general_config_round_trip() {
    let root = TempRoot::new("general");
    let path = root.0.join("config.toml");
    assert_eq!(GeneralConfig::load(&path).unwrap(), GeneralConfig::default());
    let config = GeneralConfig {
        default_profile: "turkey".into(),
        last_profile: Some("discord".into()),
        hotkey: Some("ctrl+alt+f12".into()),
        log_level: "debug".into(),
        log_to_file: false,
        auto_update: false,
    };
    config.save(&path).unwrap();
    assert_eq!(GeneralConfig::load(&path).unwrap(), config);
    std::fs::write(&path, "auto-update = false").unwrap();
    assert!(!GeneralConfig::load(&path).unwrap().auto_update);
    std::fs::write(&path, "log-level = 3").unwrap();
    assert!(matches!(GeneralConfig::load(&path), Err(ConfigError::Parse { .. })));
    std::fs::write(&path, "default-profile = \"minimal\"").unwrap();
    assert_eq!(GeneralConfig::load(&path).unwrap().log_level, "info");

    // `update` changes single keys and keeps the rest of the file.
    std::fs::write(&path, "# mine\ndefault-profile = \"minimal\"\n").unwrap();
    let updated = GeneralConfig::update(&path, &[(LAST_PROFILE_KEY, Some("turkey"))]).unwrap();
    assert_eq!(updated.last_profile.as_deref(), Some("turkey"));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "# mine\ndefault-profile = \"minimal\"\nlast-profile = \"turkey\"\n"
    );
    let updated =
        GeneralConfig::update(&path, &[(DEFAULT_PROFILE_KEY, Some("discord")), (LAST_PROFILE_KEY, None)]).unwrap();
    assert_eq!((updated.default_profile.as_str(), updated.last_profile), ("discord", None));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "# mine\ndefault-profile = \"discord\"\n");
    // A missing file is created with the one key; a broken one is left alone.
    std::fs::remove_file(&path).unwrap();
    GeneralConfig::update(&path, &[(LAST_PROFILE_KEY, Some("turkey"))]).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "last-profile = \"turkey\"\n");
    std::fs::write(&path, "log-level = 3").unwrap();
    assert!(GeneralConfig::update(&path, &[(LAST_PROFILE_KEY, None)]).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "log-level = 3");
}

#[test]
fn paths_layout() {
    let root = TempRoot::new("paths");
    let paths = Paths::with_root(&root.0);
    paths.ensure().unwrap();
    paths.ensure().unwrap();
    for dir in ["profiles", "plugins", "lists", "state", "logs", "driver"] {
        assert!(root.0.join(dir).is_dir(), "{dir}");
    }
    assert_eq!(paths.resolve_list("mine"), root.0.join("lists").join("mine.txt"));
    assert_eq!(paths.resolve_list("mine.lst"), root.0.join("lists").join("mine.lst"));
    assert_eq!(paths.resolve_list("sub/mine"), root.0.join("lists").join("sub/mine.txt"));
    let absolute = root.0.join("elsewhere.txt");
    assert_eq!(paths.resolve_list(absolute.to_str().unwrap()), absolute);
    assert_eq!(paths.learned_file(), root.0.join("state").join("learned.json"));
}

#[test]
fn every_unusable_host_pattern_is_an_error_naming_key_and_pattern() {
    let invalid = |edit: &dyn Fn(&mut Profile)| {
        let mut p = Profile::default();
        edit(&mut p);
        match p.validate() {
            Err(ConfigError::Invalid { field, message }) => format!("{field}: {message}"),
            other => panic!("expected an error, got {other:?}"),
        }
    };
    let one = |pattern: &str| vec![pattern.to_string()];
    // What the engine cannot use is rejected, wherever the pattern is.
    for pattern in ["https://bank.example", "*bank.example", "bank.example:443", "bank.example/login", "a..b", ""] {
        let message = invalid(&|p| p.targets.exclude = one(pattern));
        assert!(message.starts_with("targets.exclude[0]: "), "{message}");
        assert!(message.contains(&format!("'{pattern}' is not a host pattern")), "{message}");
        let message = invalid(&|p| p.targets.domains = vec!["ok.example".into(), pattern.into()]);
        assert!(message.starts_with("targets.domains[1]: "), "{message}");
        let message = invalid(&|p| {
            p.rules = vec![HostRule { domains: one("ok.example"), exclude: one(pattern), ..HostRule::default() }]
        });
        assert!(message.starts_with("rules[0].exclude[0]: "), "{message}");
        let message = invalid(&|p| p.rules = vec![HostRule { domains: one(pattern), ..HostRule::default() }]);
        assert!(message.starts_with("rules[0].domains[0]: "), "{message}");
    }
    // The message says what was meant.
    assert!(invalid(&|p| p.targets.exclude = one("https://bank.example/")).ends_with("'bank.example'"));
    assert!(invalid(&|p| p.targets.exclude = one("*bank.example")).contains("'*.bank.example'"));
    // Every spelling the engine accepts passes.
    let mut p = Profile::default();
    p.targets.domains = ["example.com", ".example.org", "*.example.net", "=example.edu", "Bücher.de.", "1.2.3.4"]
        .map(String::from)
        .to_vec();
    p.targets.exclude = one("=private.example.com");
    assert!(p.validate().is_ok());
}

/// A store whose paths carry a reader ([`Paths::with_reader`], what the
/// engine gets) reads every profile file through it: the profile, each
/// `extends` base and a profile file named by path. What the reader
/// refuses is not loaded, whatever the file on disk says; `NotFound` from
/// it falls back to the built-in profile of that name.
#[test]
fn a_store_with_a_reader_reads_every_profile_file_through_it() {
    use std::sync::{Arc, Mutex};
    let root = TempRoot::new("reader");
    root.write_profile("base", "extends = \"minimal\"\n[quic]\naction = \"desync\"\n");
    root.write_profile("mine", "extends = \"base\"\n");
    let outside = root.0.join("outside.toml");
    std::fs::write(&outside, "extends = \"mine\"\n").unwrap();
    let refused = Arc::new(Mutex::new(None::<PathBuf>));
    let read = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
    let paths = {
        let (refused, read) = (refused.clone(), read.clone());
        Paths::with_root(&root.0).with_reader(Arc::new(move |path: &std::path::Path| {
            read.lock().unwrap().push(path.to_path_buf());
            if refused.lock().unwrap().as_deref() == Some(path) {
                return Err(std::io::Error::other("refused by the reader"));
            }
            std::fs::read(path)
        }))
    };
    let store = ProfileStore::new(paths.clone());

    assert_eq!(store.load("mine").unwrap().quic.action, QuicAction::Desync);
    assert_eq!(store.load_file(&outside).unwrap().quic.action, QuicAction::Desync);
    let profile_file = |name: &str| paths.profile_file(name);
    let seen = read.lock().unwrap().clone();
    for path in [profile_file("mine"), profile_file("base"), profile_file("minimal"), outside.clone()] {
        assert!(seen.contains(&path), "{} was not read through the reader: {seen:?}", path.display());
    }

    for path in [profile_file("mine"), profile_file("base"), outside.clone()] {
        *refused.lock().unwrap() = Some(path.clone());
        let err = store.load_file(&outside).unwrap_err();
        assert!(err.to_string().contains("refused by the reader"), "{}: {err}", path.display());
    }
    // A refused user file never falls back to the built-in it would shadow.
    root.write_profile("minimal", "extends = \"default\"\n");
    *refused.lock().unwrap() = Some(profile_file("minimal"));
    assert!(store.load("minimal").unwrap_err().to_string().contains("refused by the reader"));
    *refused.lock().unwrap() = None;
    std::fs::remove_file(profile_file("minimal")).unwrap();
    assert_eq!(store.load("minimal").unwrap().name, "minimal", "missing: the built-in");
    assert!(store.load_file(&root.0.join("missing.toml")).is_err());
}

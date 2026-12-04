//! Unit tests for [`crate::HostList`], [`crate::HostFilter`] and
//! [`crate::normalize_host_input`].

use super::*;
use std::time::{Duration, Instant};

fn list(patterns: &[&str]) -> HostList {
    let mut l = HostList::new();
    for p in patterns {
        assert!(l.insert(p), "pattern {p:?} should be accepted");
    }
    l
}

#[test]
fn empty_list_matches_nothing() {
    let l = HostList::new();
    assert!(l.is_empty());
    assert_eq!(l.len(), 0);
    assert!(!l.matches("example.com"));
    assert!(!l.matches(""));
    assert_eq!(l.matching_rule("example.com"), None);
    assert!(l.patterns().is_empty());
}

#[test]
fn suffix_pattern_matches_name_and_subdomains() {
    let l = list(&["example.com"]);
    assert!(l.matches("example.com"));
    assert!(l.matches("www.example.com"));
    assert!(l.matches("a.b.c.example.com"));
    assert!(!l.matches("notexample.com"));
    assert!(!l.matches("ample.com"));
    assert!(!l.matches("example.com.evil.org"));
    assert!(!l.matches("example.co"));
    assert!(!l.matches("com"));
    assert!(!l.matches(""));
    assert!(!l.matches("."));
}

#[test]
fn leading_dot_is_a_suffix_pattern() {
    let l = list(&[".example.com"]);
    assert_eq!(l.patterns(), ["example.com"]);
    assert!(l.matches("example.com"));
    assert!(l.matches("x.example.com"));
    // Same pattern in another spelling is a duplicate.
    let mut l = l;
    assert!(!l.insert("example.com"));
}

#[test]
fn subdomain_only_pattern() {
    let l = list(&["*.example.com"]);
    assert!(!l.matches("example.com"));
    assert!(!l.matches("example.com."));
    assert!(l.matches("a.example.com"));
    assert!(l.matches("a.b.example.com"));
    assert!(!l.matches("aexample.com"));
    assert_eq!(
        l.matching_rule("x.example.com").as_deref(),
        Some("*.example.com")
    );
    assert_eq!(l.matching_rule("example.com"), None);
}

#[test]
fn exact_pattern() {
    let l = list(&["=example.com"]);
    assert!(l.matches("example.com"));
    assert!(l.matches("EXAMPLE.com."));
    assert!(!l.matches("www.example.com"));
    assert_eq!(
        l.matching_rule("example.com").as_deref(),
        Some("=example.com")
    );
}

#[test]
fn matching_is_case_insensitive() {
    let l = list(&["Discord.COM", "*.YouTube.com", "=X.Com"]);
    assert_eq!(l.patterns(), ["*.youtube.com", "=x.com", "discord.com"]);
    assert!(l.matches("DISCORD.COM"));
    assert!(l.matches("Gateway.Discord.Com"));
    assert!(l.matches("WWW.YOUTUBE.COM"));
    assert!(l.matches("x.COM"));
}

#[test]
fn trailing_dots_are_ignored() {
    let l = list(&["example.com.", "=exact.net.", "*.sub.org."]);
    assert_eq!(l.patterns(), ["*.sub.org", "=exact.net", "example.com"]);
    assert!(l.matches("example.com."));
    assert!(l.matches("www.example.com."));
    assert!(l.matches("exact.net."));
    assert!(l.matches("a.sub.org."));
    // Only one trailing dot is a root marker; two is an empty label.
    assert!(!l.matches("example.com.."));
    assert!(!l.matches("exact.net.."));
}

#[test]
fn max_length_hosts() {
    let base = "example.com";
    let l = list(&[base]);
    // Build a 253-byte host ending in .example.com.
    let mut host = String::new();
    while host.len() + base.len() + 2 <= 253 {
        host.push_str("a.");
    }
    let pad = 253 - base.len() - host.len();
    host.insert_str(0, &"b".repeat(pad));
    host.push_str(base);
    assert_eq!(host.len(), 253);
    assert!(l.matches(&host));
    assert!(
        l.matches(&format!("{host}.")),
        "trailing dot does not count"
    );
    let too_long = format!("c{host}");
    assert_eq!(too_long.len(), 254);
    assert!(!l.matches(&too_long));
    assert_eq!(l.matching_rule(&too_long), None);
    assert!(!l.matches(&"a".repeat(10_000)));
}

#[test]
fn most_specific_rule_wins() {
    let l = list(&[
        "example.com",
        "a.example.com",
        "*.b.example.com",
        "=c.example.com",
    ]);
    assert_eq!(
        l.matching_rule("example.com").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        l.matching_rule("x.example.com").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        l.matching_rule("a.example.com").as_deref(),
        Some("a.example.com")
    );
    assert_eq!(
        l.matching_rule("x.a.example.com").as_deref(),
        Some("a.example.com")
    );
    // *.b.example.com does not cover b.example.com itself.
    assert_eq!(
        l.matching_rule("b.example.com").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        l.matching_rule("x.b.example.com").as_deref(),
        Some("*.b.example.com")
    );
    assert_eq!(
        l.matching_rule("c.example.com").as_deref(),
        Some("=c.example.com")
    );
    assert_eq!(
        l.matching_rule("x.c.example.com").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        l.matching_rule("Deep.X.A.Example.COM.").as_deref(),
        Some("a.example.com")
    );
    assert_eq!(l.matching_rule("other.org"), None);
}

#[test]
fn exact_beats_suffix_of_same_name() {
    let l = list(&["example.com", "=example.com"]);
    assert_eq!(l.len(), 2);
    assert_eq!(
        l.matching_rule("example.com").as_deref(),
        Some("=example.com")
    );
    assert_eq!(
        l.matching_rule("www.example.com").as_deref(),
        Some("example.com")
    );
}

#[test]
fn subdomain_only_beats_suffix_of_same_name() {
    let l = list(&["example.com", "*.example.com"]);
    assert_eq!(
        l.matching_rule("www.example.com").as_deref(),
        Some("*.example.com")
    );
    assert_eq!(
        l.matching_rule("example.com").as_deref(),
        Some("example.com")
    );
}

#[test]
fn insert_reports_duplicates_and_invalid() {
    let mut l = HostList::new();
    assert!(l.insert("example.com"));
    assert!(!l.insert("example.com"));
    assert!(!l.insert("EXAMPLE.COM."));
    assert!(l.insert("*.example.com"));
    assert!(l.insert("=example.com"));
    assert!(!l.insert("=Example.com"));
    assert_eq!(l.len(), 3);
    assert!(!l.insert("exa mple.com"));
    assert!(!l.insert(""));
    assert_eq!(l.len(), 3);
    assert_eq!(
        l.patterns(),
        ["*.example.com", "=example.com", "example.com"]
    );
}

#[test]
fn invalid_patterns_are_rejected() {
    let label64 = "a".repeat(64);
    let long_name = format!(
        "{}.com",
        [
            "w".repeat(63),
            "x".repeat(63),
            "y".repeat(63),
            "z".repeat(63)
        ]
        .join(".")
    );
    assert!(long_name.len() > 253);
    let bad = [
        "",
        "   ",
        ".",
        "..",
        "*",
        "*.",
        "=",
        "=.",
        "exa mple.com",
        "example..com",
        "..example.com",
        "example.com..",
        "*.*.example.com",
        "ex*ample.com",
        "*example.com",
        "http://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "example.com#frag",
        "exa\tmple.com",
        "1.2.3",
        "example.123",
        "*.1.2.3.4",
        "*.[2001:db8::1]",
        "[2001:db8::1",
        label64.as_str(),
        long_name.as_str(),
    ];
    let mut l = HostList::new();
    for p in bad {
        assert!(!l.insert(p), "{p:?} must be rejected");
    }
    assert!(l.is_empty());
}

#[test]
fn remove_patterns() {
    let mut l = list(&["example.com", "=example.com", "*.other.org", "third.net"]);
    assert_eq!(l.len(), 4);
    assert!(!l.remove("missing.com"));
    assert!(!l.remove("*.example.com"), "kind not present");
    assert!(!l.remove("not valid"));
    assert!(l.remove("EXAMPLE.com."));
    assert_eq!(l.len(), 3);
    // The exact pattern for the same name survives.
    assert!(l.matches("example.com"));
    assert!(!l.matches("www.example.com"));
    assert!(l.remove("=example.com"));
    assert!(!l.matches("example.com"));
    assert!(!l.remove("=example.com"));
    assert!(l.remove("*.other.org"));
    assert_eq!(l.patterns(), ["third.net"]);
    assert!(l.matches("a.third.net"));
    assert!(l.remove(".third.net"));
    assert!(l.is_empty());
    assert!(!l.matches("third.net"));
    // Re-adding after removal works.
    assert!(l.insert("third.net"));
    assert!(l.matches("x.third.net"));
}

#[test]
fn contains_and_clear() {
    let mut l = list(&["example.com", "*.sub.org"]);
    assert!(l.contains("Example.com."));
    assert!(l.contains(".example.com"));
    assert!(!l.contains("=example.com"));
    assert!(!l.contains("www.example.com"), "covered but not present");
    assert!(l.contains("*.sub.org"));
    assert!(!l.contains("sub.org"));
    assert!(!l.contains("bad pattern"));
    l.clear();
    assert!(l.is_empty());
    assert!(!l.matches("example.com"));
    assert!(l.insert("example.com"));
}

#[test]
fn list_syntax_comments_and_stats() {
    let text = "\u{FEFF}# header comment\r\n\
                ; semicolon comment\r\n\
                \r\n\
                example.com\r\n\
                \x20  spaced.org   \r\n\
                inline.net # trailing comment\r\n\
                tabbed.net\t# tab before hash\n\
                hash#inside.com\n\
                *.wild.io\n\
                =exact.io ; not a comment marker\n\
                =exact.io\n\
                EXAMPLE.COM.\n\
                two words.com\n\
                bad..label\n\
                #indented comment follows\n\
                \t# indented comment\n";
    let mut l = HostList::new();
    let stats = l.extend_from_str(text);
    assert_eq!(
        stats,
        LoadStats {
            added: 6,
            duplicates: 1,
            rejected: 4,
        }
    );
    assert_eq!(
        l.patterns(),
        [
            "*.wild.io",
            "=exact.io",
            "example.com",
            "inline.net",
            "spaced.org",
            "tabbed.net"
        ]
    );
    assert_eq!(l.len(), 6);
}

#[test]
fn extend_from_str_handles_odd_input() {
    let mut l = HostList::new();
    assert_eq!(l.extend_from_str(""), LoadStats::default());
    assert_eq!(l.extend_from_str("\n\n\r\n"), LoadStats::default());
    assert_eq!(l.extend_from_str("no-newline.com").added, 1);
    let stats = l.extend_from_str("\0\u{7f}\u{FFFD}\n\u{202e}moc.live\n");
    assert_eq!(stats.added, 0);
    assert_eq!(stats.rejected, 2);
    assert!(l.matches("no-newline.com"));
}

#[test]
fn load_stats_merge() {
    let a = LoadStats {
        added: 1,
        duplicates: 2,
        rejected: 3,
    };
    let b = LoadStats {
        added: 10,
        duplicates: 20,
        rejected: 30,
    };
    assert_eq!(
        a.merged(b),
        LoadStats {
            added: 11,
            duplicates: 22,
            rejected: 33,
        }
    );
}

fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("fastdpi-hostlist-{}-{name}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn load_file_utf8_with_bom() {
    let path = temp_file(
        "bom.txt",
        b"\xEF\xBB\xBFexample.com\n# c\n*.x.org\nbad entry\n",
    );
    let mut l = HostList::new();
    let stats = l.load_file(&path).unwrap();
    std::fs::remove_file(&path).ok();
    assert_eq!(
        stats,
        LoadStats {
            added: 2,
            duplicates: 0,
            rejected: 1,
        }
    );
    assert!(l.matches("www.example.com"));
    assert!(l.matches("a.x.org"));
}

#[test]
fn load_file_tolerates_invalid_utf8_in_comments() {
    // Windows-1254 encoded comment ("# Türkçe") followed by a valid entry.
    let path = temp_file("ansi.txt", b"# T\xFCrk\xE7e\nexample.com\n");
    let mut l = HostList::new();
    let stats = l.load_file(&path).unwrap();
    std::fs::remove_file(&path).ok();
    assert_eq!(stats.added, 1);
    assert_eq!(stats.rejected, 0);
}

#[test]
fn load_file_utf16() {
    let text = "# utf-16\r\nexample.com\r\n=exact.net\r\n";
    let mut le = vec![0xFF, 0xFE];
    let mut be = vec![0xFE, 0xFF];
    for unit in text.encode_utf16() {
        le.extend_from_slice(&unit.to_le_bytes());
        be.extend_from_slice(&unit.to_be_bytes());
    }
    for (name, bytes) in [("le.txt", le), ("be.txt", be)] {
        let path = temp_file(name, &bytes);
        let mut l = HostList::new();
        let stats = l.load_file(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(stats.added, 2, "{name}");
        assert_eq!(stats.rejected, 0, "{name}");
        assert!(l.matches("exact.net"));
    }
}

#[test]
fn load_file_missing_reports_path() {
    let path = std::env::temp_dir().join("fastdpi-hostlist-definitely-missing.txt");
    let err = HostList::new().load_file(&path).unwrap_err();
    match &err {
        HostListError::Io { path: p, .. } => assert!(p.contains("definitely-missing")),
        other => panic!("unexpected error {other:?}"),
    }
    assert!(err.to_string().contains("definitely-missing"));
}

#[test]
fn load_builtin_by_name() {
    let mut l = HostList::new();
    let stats = l.load_builtin("Discord").unwrap();
    assert!(stats.added > 5);
    assert_eq!(stats.rejected, 0);
    assert!(l.matches("gateway.discord.gg"));
    assert!(l.matches("cdn.discordapp.com"));
    // Loading again only yields duplicates.
    let again = l.load_builtin("discord").unwrap();
    assert_eq!(again.added, 0);
    assert_eq!(again.duplicates, stats.added);
    match l.load_builtin("no-such-list") {
        Err(HostListError::UnknownBuiltin(name)) => assert_eq!(name, "no-such-list"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn idn_patterns_match_punycode_hosts() {
    let l = list(&["Bücher.de", "*.пример.рф"]);
    assert_eq!(
        l.patterns(),
        ["*.xn--e1afmkfd.xn--p1ai", "xn--bcher-kva.de"]
    );
    assert!(l.matches("xn--bcher-kva.de"));
    assert!(l.matches("WWW.XN--BCHER-KVA.DE"));
    assert!(l.matches("mail.xn--e1afmkfd.xn--p1ai"));
    assert!(!l.matches("xn--e1afmkfd.xn--p1ai"));
}

#[test]
fn ip_literal_patterns() {
    let l = list(&["1.2.3.4", "=10.0.0.1", "[2001:DB8::1]", "fe80::1"]);
    assert!(l.matches("1.2.3.4"));
    assert!(l.matches("1.2.3.4."));
    assert!(l.matches("10.0.0.1"));
    // An address has no subdomains.
    assert!(!l.matches("5.1.2.3.4"));
    assert!(!l.matches("1.1.2.3.4"));
    assert!(!l.matches("1.2.3.5"));
    // IPv6 literals compare in canonical form, brackets optional.
    assert!(l.matches("2001:db8::1"));
    assert!(l.matches("2001:DB8:0:0:0:0:0:1"));
    assert!(l.matches("[2001:db8::1]"));
    assert!(l.matches("FE80:0::1"));
    assert!(!l.matches("2001:db8::2"));
    assert!(!l.matches("[2001:db8::1"));
    assert!(!l.matches("::::"));
    assert_eq!(
        l.matching_rule("2001:0db8::1").as_deref(),
        Some("2001:db8::1")
    );
    assert_eq!(l.matching_rule("10.0.0.1").as_deref(), Some("=10.0.0.1"));
}

#[test]
fn numeric_suffix_hosts_do_not_walk_labels() {
    // A pattern such as "4" can never be inserted, but make sure hosts that
    // look like IPv4 addresses never match a domain pattern by suffix.
    let l = list(&["example.com"]);
    assert!(!l.matches("example.com.1"));
    assert!(!l.matches("1.2.3.4"));
}

#[test]
fn hostile_hosts_do_not_panic() {
    let l = list(&["example.com", "*.wild.org", "=e.net", "1.2.3.4", "::1"]);
    let long = "a.".repeat(200);
    let inputs = [
        "",
        ".",
        "..",
        "...",
        ".example.com",
        "example.com..",
        "\0",
        "\u{FFFD}.example.com",
        "ü.example.com",
        "[",
        "]",
        "[]",
        "[::1",
        "::1]",
        ":",
        "%",
        "example.com:443",
        long.as_str(),
        "\u{10FFFF}",
    ];
    for h in inputs {
        let _ = l.matches(h);
        let _ = l.matching_rule(h);
    }
    // A non-ASCII label below a listed domain still matches the parent.
    assert!(l.matches("ü.example.com"));
    assert!(l.matches(".example.com"));
}

#[test]
fn from_iterator_and_extend_skip_invalid() {
    let mut l: HostList = ["a.com", "bad pattern", "b.com", "a.com"]
        .into_iter()
        .collect();
    assert_eq!(l.len(), 2);
    l.extend(["c.com", ""]);
    assert_eq!(l.patterns(), ["a.com", "b.com", "c.com"]);
}

#[test]
fn clone_is_independent() {
    let mut a = list(&["example.com"]);
    let b = a.clone();
    assert!(a.remove("example.com"));
    assert!(!a.matches("example.com"));
    assert!(b.matches("www.example.com"));
}

#[test]
fn debug_output() {
    let small = list(&["b.com", "a.com"]);
    let s = format!("{small:?}");
    assert!(s.contains("len: 2"), "{s}");
    assert!(s.contains("a.com"), "{s}");
    let mut big = HostList::new();
    big.load_builtin("common").unwrap();
    let s = format!("{big:?}");
    assert!(s.starts_with("HostList { len: "), "{s}");
    assert!(s.ends_with(".. }"), "{s}");
}

#[test]
fn host_filter_semantics() {
    let f = HostFilter::default();
    assert!(!f.matches("example.com"));

    let f = HostFilter {
        all: false,
        include: list(&["discord.com", "youtube.com"]),
        exclude: list(&["=status.discord.com", "*.ads.youtube.com"]),
    };
    assert!(f.matches("discord.com"));
    assert!(f.matches("cdn.discord.com"));
    assert!(!f.matches("status.discord.com"));
    assert!(f.matches("x.status.discord.com"));
    assert!(f.matches("ads.youtube.com"));
    assert!(!f.matches("x.ads.youtube.com"));
    assert!(!f.matches("example.org"));

    let f = HostFilter {
        all: true,
        include: HostList::new(),
        exclude: list(&["bank.example", "=gov.example"]),
    };
    assert!(f.matches("anything.test"));
    assert!(f.matches(""));
    assert!(!f.matches("login.bank.example"));
    assert!(!f.matches("BANK.EXAMPLE."));
    assert!(!f.matches("gov.example"));
    assert!(f.matches("www.gov.example"));
}

#[test]
fn normalize_host_input_cases() {
    let cases: &[(&str, Option<&str>)] = &[
        ("example.com", Some("example.com")),
        ("  Example.COM  ", Some("example.com")),
        ("example.com.", Some("example.com")),
        ("https://Example.com:443/x", Some("example.com")),
        ("http://example.com", Some("example.com")),
        ("HTTPS://WWW.Example.com/", Some("www.example.com")),
        (
            "wss://gateway.discord.gg/?v=10&encoding=json",
            Some("gateway.discord.gg"),
        ),
        ("//cdn.example.com/lib.js", Some("cdn.example.com")),
        ("example.com/path?q=1#frag", Some("example.com")),
        ("example.com?q", Some("example.com")),
        ("example.com#frag", Some("example.com")),
        ("example.com:8080", Some("example.com")),
        ("example.com:", Some("example.com")),
        ("example.com.:443", Some("example.com")),
        ("user:pass@host.example:81/p", Some("host.example")),
        ("ftp://user@files.example.org", Some("files.example.org")),
        ("https://a@b@c.example/x", Some("c.example")),
        ("http://[2001:DB8::1]:443/", Some("2001:db8::1")),
        ("[2001:db8:0::1]", Some("2001:db8::1")),
        ("2001:db8::1", Some("2001:db8::1")),
        ("[fe80::1%25eth0]:80", Some("fe80::1")),
        ("fe80::1%eth0", Some("fe80::1")),
        ("http://192.168.1.1:8080/admin", Some("192.168.1.1")),
        ("https://Bücher.de/", Some("xn--bcher-kva.de")),
        ("localhost:3000", Some("localhost")),
        ("example.com\\path", Some("example.com")),
        ("", None),
        ("   ", None),
        ("https://", None),
        ("http:///path", None),
        ("/path/only", None),
        ("example.com:abc", None),
        ("example.com:123456", None),
        ("exa mple.com", None),
        ("*.example.com", None),
        ("example..com", None),
        ("[2001:db8::1", None),
        ("[2001:db8::1]x", None),
        ("[not-an-ip]", None),
        ("user@", None),
        ("1.2.3", None),
        (".", None),
    ];
    for (input, expected) in cases {
        assert_eq!(
            normalize_host_input(input).as_deref(),
            *expected,
            "input {input:?}"
        );
    }
}

#[test]
fn normalized_input_round_trips_into_list() {
    let mut l = HostList::new();
    let host = normalize_host_input("https://Discord.com/channels/@me").unwrap();
    assert!(l.insert(&host));
    assert!(l.matches("discord.com"));
    let v6 = normalize_host_input("http://[2001:db8::7]/").unwrap();
    assert!(l.insert(&v6));
    assert!(l.matches("2001:db8:0::7"));
}

#[test]
fn matching_performance_sanity() {
    let mut l = HostList::new();
    for name in ["common", "ru-blocked", "tr-blocked"] {
        l.load_builtin(name).unwrap();
    }
    // Pad with many unrelated names so the table is realistically sized.
    for i in 0..5_000 {
        l.insert(&format!("site{i}.example{}.net", i % 97));
    }
    let hosts = [
        "rr3---sn-4g5e6nzz.googlevideo.com",
        "gateway.discord.gg",
        "www.example.org",
        "i.ytimg.com",
        "a.very.deep.subdomain.chain.of.some.unlisted-site.co.uk",
        "cdn.discordapp.com",
        "site1234.example70.net",
        "unknown.invalid",
        "WWW.YOUTUBE.COM.",
        "203.0.113.9",
    ];
    let iterations: usize = if cfg!(debug_assertions) {
        100_000
    } else {
        1_000_000
    };
    let budget = if cfg!(debug_assertions) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(1)
    };
    let start = Instant::now();
    let mut hits = 0usize;
    for i in 0..iterations {
        let host = hosts[i % hosts.len()];
        if l.matches(std::hint::black_box(host)) {
            hits += 1;
        }
    }
    let elapsed = start.elapsed();
    eprintln!(
        "{iterations} lookups in {elapsed:?} ({:.1} ns/lookup, {} patterns)",
        elapsed.as_secs_f64() * 1e9 / iterations as f64,
        l.len()
    );
    assert_eq!(hits, iterations / hosts.len() * 6);
    assert!(
        elapsed < budget,
        "{iterations} lookups took {elapsed:?} (budget {budget:?})"
    );
}

//! Built-in lists and list files, through the public API only.

use std::path::PathBuf;

use fastdpi_hostlist::{HostList, HostListError, builtin};

const REQUIRED: &[&str] = &[
    "discord",
    "youtube",
    "roblox",
    "twitter",
    "telegram",
    "wattpad",
    "cloudflare-ech",
    "tr-blocked",
    "ru-blocked",
    "common",
];

#[test]
fn every_required_list_exists_and_names_are_sorted() {
    let names: Vec<&str> = builtin::all().iter().map(|l| l.name).collect();
    for name in REQUIRED {
        assert!(names.contains(name), "missing built-in list {name}");
    }
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(names, sorted, "built-in lists must be sorted by name and unique");
}

#[test]
fn every_list_is_clean() {
    for list in builtin::all() {
        assert!(!list.description.is_empty(), "{} has no description", list.name);
        assert!(list.content.starts_with('#'), "{} must start with a comment header", list.name);
        let mut hosts = HostList::new();
        let stats = hosts.extend_from_str(list.content);
        assert!(stats.added > 0, "{} is empty", list.name);
        assert_eq!(stats.rejected, 0, "{} has invalid patterns", list.name);
        assert_eq!(stats.duplicates, 0, "{} repeats patterns", list.name);
    }
}

#[test]
fn lookup_is_case_insensitive() {
    assert_eq!(builtin::get("Discord").map(|l| l.name), Some("discord"));
    assert_eq!(builtin::get("TR-BLOCKED").map(|l| l.name), Some("tr-blocked"));
    assert!(builtin::get("nope").is_none());
}

fn patterns_of(name: &str) -> Vec<String> {
    let mut hosts = HostList::new();
    hosts.load_builtin(name).expect("built-in list");
    hosts.patterns()
}

#[test]
fn composite_lists_contain_their_members() {
    let members = [
        ("common", &["discord", "youtube", "twitter", "telegram", "roblox"][..]),
        ("tr-blocked", &["discord", "roblox", "wattpad"][..]),
        ("ru-blocked", &["youtube", "discord", "twitter", "telegram", "roblox", "cloudflare-ech"][..]),
    ];
    for (composite, parts) in members {
        let all = patterns_of(composite);
        for part in parts {
            for pattern in patterns_of(part) {
                assert!(all.contains(&pattern), "{composite} lacks {pattern} from {part}");
            }
        }
    }
}

#[test]
fn well_known_hosts_match_their_lists() {
    let cases = [
        ("discord", "gateway.discord.gg"),
        ("discord", "media.discordapp.net"),
        ("discord", "frankfurt1234.discord.media"),
        ("youtube", "rr3---sn-abc.googlevideo.com"),
        ("youtube", "i.ytimg.com"),
        ("twitter", "pbs.twimg.com"),
        ("twitter", "x.com"),
        ("telegram", "web.telegram.org"),
        ("roblox", "tr.rbxcdn.com"),
        ("wattpad", "www.wattpad.com"),
        ("cloudflare-ech", "cloudflare-ech.com"),
        ("tr-blocked", "discord.com"),
        ("tr-blocked", "eksisozluk.com"),
        // Blocked in the Turkish field test (docs/field-tests.md).
        ("tr-blocked", "pastebin.com"),
        ("tr-blocked", "protonvpn.com"),
        ("tr-blocked", "www.nordvpn.com"),
        ("tr-blocked", "wikileaks.org"),
        ("ru-blocked", "www.instagram.com"),
        ("ru-blocked", "www.youtube.com"),
        ("common", "t.me"),
    ];
    for (list, host) in cases {
        let mut hosts = HostList::new();
        hosts.load_builtin(list).expect("built-in list");
        assert!(hosts.matches(host), "{list} should match {host}");
        assert!(!hosts.matches("example.org"), "{list} should not match example.org");
    }
}

fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fastdpi-hostlist-tests");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write temp file");
    path
}

#[test]
fn load_file_reads_lists_with_bom_and_crlf() {
    let path = temp_file(
        "bom.txt",
        b"\xEF\xBB\xBF# my list\r\nexample.com\r\n*.cdn.example.net # cdn\r\nnot valid\r\nexample.com\r\n",
    );
    let mut hosts = HostList::new();
    let stats = hosts.load_file(&path).expect("load");
    assert_eq!((stats.added, stats.duplicates, stats.rejected), (2, 1, 1));
    assert_eq!(stats.rejected_lines.len(), 1);
    assert_eq!(stats.rejected_lines[0].line, 4, "counted from the first line, comments included");
    assert_eq!(stats.rejected_lines[0].error.pattern(), "not valid");
    assert!(hosts.matches("www.example.com"));
    assert!(hosts.matches("img.cdn.example.net"));
    assert!(!hosts.matches("cdn.example.net"));
}

#[test]
fn load_file_reports_io_errors_with_the_path() {
    let missing = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("does-not-exist.txt");
    let err = HostList::new().load_file(&missing).expect_err("missing file");
    match &err {
        HostListError::Io { path, source } => {
            assert!(path.ends_with("does-not-exist.txt"));
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("unexpected error {other:?}"),
    }
    assert!(err.to_string().contains("does-not-exist.txt"));
}

#[test]
fn concatenated_lists_keep_their_names() {
    // `cat a.txt b.txt` of two UTF-8 files with a byte order mark puts the
    // second one at the start of a line; a doubled one is a file saved
    // twice with a BOM. Found by fuzzing: the mark became part of the name,
    // and loading from a file or from text disagreed.
    let text = "\u{feff}\u{feff}first.example\n\u{feff}second.example\n";
    let path = temp_file("concatenated.txt", text.as_bytes());
    let mut from_file = HostList::new();
    from_file.load_file(&path).expect("load");
    let mut from_text = HostList::new();
    from_text.extend_from_str(text);
    for hosts in [&from_file, &from_text] {
        assert_eq!(hosts.patterns(), ["first.example", "second.example"]);
    }
}

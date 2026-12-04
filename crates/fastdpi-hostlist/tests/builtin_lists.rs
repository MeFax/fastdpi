//! Hygiene checks for the curated lists in `lists/`.

use fastdpi_hostlist::{HostList, LoadStats, builtin};
use std::collections::BTreeSet;
use std::path::Path;

fn load(name: &str) -> (HostList, LoadStats) {
    let mut l = HostList::new();
    let stats = l.load_builtin(name).expect("builtin exists");
    (l, stats)
}

#[test]
fn required_lists_exist() {
    for name in [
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
    ] {
        assert!(builtin::get(name).is_some(), "missing built-in list {name}");
    }
}

#[test]
fn all_is_sorted_by_name() {
    let names: Vec<&str> = builtin::all().iter().map(|l| l.name).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(names, sorted);
}

#[test]
fn every_list_parses_cleanly() {
    for list in builtin::all() {
        let (l, stats) = load(list.name);
        assert!(stats.added > 0, "{} is empty", list.name);
        assert_eq!(stats.rejected, 0, "{} has invalid entries", list.name);
        assert_eq!(stats.duplicates, 0, "{} has duplicate entries", list.name);
        assert_eq!(l.len(), stats.added);
        assert!(
            !list.description.is_empty(),
            "{} lacks a description",
            list.name
        );
        assert!(
            list.content.trim_start().starts_with('#'),
            "{} must start with a header comment",
            list.name
        );
        for p in l.patterns() {
            let name = p.trim_start_matches('=').trim_start_matches("*.");
            if !p.starts_with("*.") {
                assert!(l.matches(name), "{}: {p} does not match itself", list.name);
            }
            if !p.starts_with('=') {
                assert!(l.matches(&format!("sub.{name}")), "{}: {p}", list.name);
            }
        }
    }
}

#[test]
fn entries_are_canonical_and_one_per_line() {
    // The files are kept in canonical spelling, so what a reader sees in the
    // repository is exactly what gets matched.
    for list in builtin::all() {
        for line in list.content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(
                !line.contains(char::is_whitespace),
                "{}: {line:?}",
                list.name
            );
            assert_eq!(line, line.to_ascii_lowercase(), "{}: {line:?}", list.name);
            assert!(!line.ends_with('.'), "{}: {line:?}", list.name);
            let mut one = HostList::new();
            assert!(one.insert(line), "{}: {line:?}", list.name);
            assert_eq!(
                one.patterns(),
                [line],
                "{}: {line:?} not canonical",
                list.name
            );
        }
    }
}

#[test]
fn every_list_file_is_embedded() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("lists");
    let files: BTreeSet<String> = std::fs::read_dir(&dir)
        .expect("lists dir")
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            Some(name.strip_suffix(".txt")?.to_string())
        })
        .collect();
    let names: BTreeSet<String> = builtin::all().iter().map(|l| l.name.to_string()).collect();
    assert_eq!(files, names);
}

#[test]
fn composites_are_unions() {
    let union_of = |names: &[&str]| -> BTreeSet<String> {
        names.iter().flat_map(|n| load(n).0.patterns()).collect()
    };
    let common: BTreeSet<String> = load("common").0.patterns().into_iter().collect();
    assert_eq!(
        common,
        union_of(&[
            "discord", "youtube", "roblox", "twitter", "telegram", "wattpad"
        ])
    );

    let tr: BTreeSet<String> = load("tr-blocked").0.patterns().into_iter().collect();
    assert!(tr.is_superset(&union_of(&["discord", "roblox", "wattpad"])));
    let ru: BTreeSet<String> = load("ru-blocked").0.patterns().into_iter().collect();
    assert!(ru.is_superset(&union_of(&[
        "youtube",
        "discord",
        "twitter",
        "cloudflare-ech"
    ])));
}

#[test]
fn key_hosts_are_covered() {
    let cases: &[(&str, &[&str])] = &[
        (
            "discord",
            &[
                "discord.com",
                "gateway.discord.gg",
                "cdn.discordapp.com",
                "media.discordapp.net",
                "c-ams06-0001.discord.media",
                "discord-attachments-uploads-prd.storage.googleapis.com",
                "dis.gd",
                "discordstatus.com",
            ],
        ),
        (
            "youtube",
            &[
                "www.youtube.com",
                "m.youtube.com",
                "youtu.be",
                "rr4---sn-u0g3uxax3-xncl.googlevideo.com",
                "i.ytimg.com",
                "yt3.ggpht.com",
                "yt3.googleusercontent.com",
                "youtubei.googleapis.com",
                "www.youtube-nocookie.com",
            ],
        ),
        (
            "roblox",
            &["www.roblox.com", "apis.roblox.com", "setup.rbxcdn.com"],
        ),
        (
            "twitter",
            &["x.com", "api.twitter.com", "pbs.twimg.com", "t.co"],
        ),
        ("telegram", &["web.telegram.org", "t.me", "telegra.ph"]),
        ("wattpad", &["www.wattpad.com", "img.wattpad.com"]),
        ("cloudflare-ech", &["cloudflare-ech.com"]),
        (
            "tr-blocked",
            &["discord.com", "www.roblox.com", "www.wattpad.com"],
        ),
        (
            "ru-blocked",
            &[
                "www.youtube.com",
                "discord.com",
                "www.instagram.com",
                "x.com",
                "www.linkedin.com",
                "cloudflare-ech.com",
            ],
        ),
        (
            "common",
            &[
                "discord.gg",
                "googlevideo.com",
                "roblox.com",
                "t.me",
                "x.com",
            ],
        ),
    ];
    for (list, hosts) in cases {
        let (l, _) = load(list);
        for h in *hosts {
            assert!(l.matches(h), "{list} should match {h}");
        }
    }
}

#[test]
fn shared_infrastructure_is_not_swallowed() {
    // Lists must stay precise: broad shared domains are never listed.
    for list in builtin::all() {
        let (l, _) = load(list.name);
        for host in [
            "www.google.com",
            "fonts.googleapis.com",
            "storage.googleapis.com",
            "lh3.googleusercontent.com",
            "www.cloudflare.com",
            "github.com",
            "microsoft.com",
            "steampowered.com",
            "co",
            "com",
        ] {
            assert!(!l.matches(host), "{} must not match {host}", list.name);
        }
    }
}

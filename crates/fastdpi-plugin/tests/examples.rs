//! The example plugins shipped in `<repo>/plugins` must load and behave as
//! documented.

use std::path::PathBuf;

use fastdpi_plugin::{
    ConnectionEvent, Decision, PluginHost, PluginLimits, ResultEvent, inspect_file,
};

const EXAMPLES: [&str; 3] = ["game-guard", "youtube-boost", "sni-logger"];

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("plugins")
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn host_with(list: &[&str], settings: &dyn Fn(&str) -> Option<serde_json::Value>) -> PluginHost {
    let mut host = PluginHost::new(PluginLimits::default());
    host.load_named(&plugins_dir(), &names(list), settings)
        .unwrap_or_else(|err| panic!("{err}"));
    host
}

fn ev<'a>(
    protocol: &'a str,
    host: Option<&'a str>,
    app: Option<&'a str>,
    strategy: Option<&'a str>,
) -> ConnectionEvent<'a> {
    ConnectionEvent {
        protocol,
        host,
        app,
        pid: Some(1000),
        remote_ip: "142.250.74.14".parse().expect("ip"),
        remote_port: 443,
        local_port: 51000,
        strategy,
        level: 0,
        payload_len: 512,
    }
}

const VIDEO: Option<&str> = Some("rr4---sn-4g5e6nsz.googlevideo.com");
const TARGETED: Option<&str> = Some("split(1)");

#[test]
fn every_example_inspects_cleanly() {
    for name in EXAMPLES {
        let path = plugins_dir().join(format!("{name}.lua"));
        let info = inspect_file(&path).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(info.name, name);
        assert_eq!(info.version, "1.0.0");
        assert!(!info.description.is_empty(), "{name} needs a description");
        assert!(info.has_on_connection, "{name}");
        assert!(info.active);
    }
}

#[test]
fn all_examples_load_together() {
    let host = host_with(&EXAMPLES, &|_| None);
    let infos = host.plugins();
    assert_eq!(
        infos.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
        EXAMPLES
    );
    assert!(host.wants_connections());
    assert!(host.wants_results());
}

#[test]
fn game_guard_passes_games() {
    let mut host = host_with(&["game-guard"], &|_| None);
    for app in [
        "VALORANT-Win64-Shipping.exe",
        "cs2.exe",
        "League of Legends.exe",
        "r5apex.exe",
    ] {
        assert_eq!(
            host.on_connection(&ev("tls", Some("example.com"), Some(app), TARGETED)),
            Decision::Pass,
            "{app}"
        );
    }
    assert_eq!(
        host.on_connection(&ev(
            "tls",
            Some("example.com"),
            Some("chrome.exe"),
            TARGETED
        )),
        Decision::Default
    );
    assert_eq!(
        host.on_connection(&ev("tls", Some("example.com"), None, TARGETED)),
        Decision::Default
    );
}

#[test]
fn game_guard_settings() {
    let settings = |_: &str| {
        Some(serde_json::json!({ "extra": ["MyGame.exe"], "allow": ["cs2.exe"], "log": false }))
    };
    let mut host = host_with(&["game-guard"], &settings);
    assert_eq!(
        host.on_connection(&ev("udp", None, Some("mygame.exe"), None)),
        Decision::Pass
    );
    assert_eq!(
        host.on_connection(&ev("tls", None, Some("cs2.exe"), TARGETED)),
        Decision::Default
    );
}

#[test]
fn youtube_boost_strengthens_video_traffic() {
    let mut host = host_with(&["youtube-boost"], &|_| None);
    assert_eq!(
        host.on_connection(&ev("tls", VIDEO, Some("chrome.exe"), TARGETED)),
        Decision::Strategy("fake(fooling=badseq, repeat=3) disorder(1, midsni)".into())
    );
    assert_eq!(
        host.on_connection(&ev("quic", VIDEO, Some("chrome.exe"), TARGETED)),
        Decision::Drop
    );
    // Out of fastdpi's scope: untouched.
    assert_eq!(
        host.on_connection(&ev("tls", VIDEO, Some("chrome.exe"), None)),
        Decision::Default
    );
    // Other hosts: untouched.
    assert_eq!(
        host.on_connection(&ev("tls", Some("www.youtube.com"), None, TARGETED)),
        Decision::Default
    );
    assert_eq!(
        host.on_connection(&ev("tls", None, None, TARGETED)),
        Decision::Default
    );
}

#[test]
fn youtube_boost_settings() {
    let settings = |_: &str| {
        Some(serde_json::json!({
            "strategy": "fakedsplit(midsni, fooling=md5sig)",
            "quic": "keep",
            "hosts": ["ytimg.com"],
            "only_targeted": false
        }))
    };
    let mut host = host_with(&["youtube-boost"], &settings);
    assert_eq!(
        host.on_connection(&ev("tls", Some("i.ytimg.com"), None, None)),
        Decision::Strategy("fakedsplit(midsni, fooling=md5sig)".into())
    );
    assert_eq!(
        host.on_connection(&ev("quic", VIDEO, None, TARGETED)),
        Decision::Default
    );

    let quic_strategy = |_: &str| Some(serde_json::json!({ "quic": "fake(repeat=6)" }));
    let mut host = host_with(&["youtube-boost"], &quic_strategy);
    assert_eq!(
        host.on_connection(&ev("quic", VIDEO, None, TARGETED)),
        Decision::Strategy("fake(repeat=6)".into())
    );
}

#[test]
fn sni_logger_never_decides() {
    let settings = |_: &str| Some(serde_json::json!({ "level": "debug", "max_entries": 2 }));
    let mut host = host_with(&["sni-logger"], &settings);
    for i in 0..50 {
        let name = format!("host{i}.example.com");
        assert_eq!(
            host.on_connection(&ev("tls", Some(&name), Some("chrome.exe"), TARGETED)),
            Decision::Default
        );
        assert_eq!(
            host.on_connection(&ev("quic", Some(&name), None, None)),
            Decision::Default
        );
    }
    assert_eq!(
        host.on_connection(&ev("tls", None, None, None)),
        Decision::Default
    );
    for success in [true, false] {
        host.on_result(&ResultEvent {
            host: "x.com",
            app: None,
            strategy: None,
            success,
            reason: "test",
        });
    }
    assert!(host.plugins().iter().all(|p| p.active));
}

#[test]
fn sni_logger_app_filter() {
    let settings = |_: &str| {
        Some(serde_json::json!({ "apps": ["Chrome.exe"], "once": false, "results": false }))
    };
    let mut host = host_with(&["sni-logger"], &settings);
    for app in [Some("chrome.exe"), Some("firefox.exe"), None] {
        assert_eq!(
            host.on_connection(&ev("tls", VIDEO, app, TARGETED)),
            Decision::Default
        );
    }
    host.on_result(&ResultEvent {
        host: "x.com",
        app: Some("chrome.exe"),
        strategy: None,
        success: true,
        reason: "ok",
    });
    assert!(host.plugins()[0].active);
}

#[test]
fn guard_wins_over_boost_when_listed_first() {
    let mut host = host_with(&EXAMPLES, &|_| None);
    assert_eq!(
        host.on_connection(&ev("tls", VIDEO, Some("cs2.exe"), TARGETED)),
        Decision::Pass
    );
    assert!(matches!(
        host.on_connection(&ev("tls", VIDEO, Some("chrome.exe"), TARGETED)),
        Decision::Strategy(_)
    ));
    assert_eq!(
        host.on_connection(&ev(
            "tls",
            Some("example.org"),
            Some("chrome.exe"),
            TARGETED
        )),
        Decision::Default
    );
    assert!(host.plugins().iter().all(|p| p.active));
}

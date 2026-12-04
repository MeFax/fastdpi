//! The example plugins shipped in `<repo>/plugins` load and behave as their
//! comments describe.

mod common;

use common::{event, host, repo_root, result_event};
use fastdpi_plugin::{ConnectionEvent, Decision, PluginError, inspect_file};
use serde_json::json;

fn plugins_dir() -> std::path::PathBuf {
    repo_root().join("plugins")
}

fn example_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(plugins_dir())
        .expect("plugins directory")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.extension()? != "lua" {
                return None;
            }
            path.file_stem()?.to_str().map(str::to_owned)
        })
        .collect();
    names.sort();
    names
}

#[test]
fn every_example_loads_and_declares_its_file_name() {
    let names = example_names();
    assert!(names.len() >= 3, "expected the example plugins, found {names:?}");
    for name in &names {
        let info = inspect_file(&plugins_dir().join(format!("{name}.lua"))).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&info.name, name, "file name and declared name differ");
        assert!(!info.version.is_empty() && !info.description.is_empty(), "{name} lacks metadata");
        assert!(info.has_on_connection || info.has_on_result, "{name} has no hooks");
    }
    // All of them together, the way a profile enables them.
    let mut host = host();
    let infos = host.load_named(&plugins_dir(), &names, &|_| None).expect("load all examples");
    assert_eq!(infos.len(), names.len());
    assert_eq!(host.on_connection(&event(Some("example.org"))), Decision::Default);
    host.on_result(&result_event("example.org", false));
    assert!(host.plugins().iter().all(|p| p.active));
}

fn tls(host: &str) -> ConnectionEvent<'_> {
    event(Some(host))
}

#[test]
fn youtube_boost() {
    let names = ["youtube-boost".to_owned()];
    let mut host = host();
    host.load_named(&plugins_dir(), &names, &|_| None).expect("load");
    let default = Decision::Strategy("fake(fooling=badseq, repeat=3) disorder(1, midsni)".into());
    assert_eq!(host.on_connection(&tls("rr4---sn-4g5e6nzz.googlevideo.com")), default);
    assert_eq!(host.on_connection(&tls("googlevideo.com")), default);
    assert_eq!(host.on_connection(&tls("www.youtube.com")), Decision::Default);
    assert_eq!(host.on_connection(&event(None)), Decision::Default);
    let quic = ConnectionEvent { protocol: "quic", ..tls("rr1.googlevideo.com") };
    assert_eq!(host.on_connection(&quic), Decision::Default);

    let settings = |_: &str| Some(json!({ "strategy": "split(2)", "hosts": ["*.ytimg.com", "=youtube.com"] }));
    let mut host = common::host();
    host.load_named(&plugins_dir(), &names, &settings).expect("load with settings");
    assert_eq!(host.on_connection(&tls("i.ytimg.com")), Decision::Strategy("split(2)".into()));
    assert_eq!(host.on_connection(&tls("youtube.com")), Decision::Strategy("split(2)".into()));
    assert_eq!(host.on_connection(&tls("www.youtube.com")), Decision::Default);
    assert_eq!(host.on_connection(&tls("rr1.googlevideo.com")), Decision::Default);

    for bad in [json!({ "hosts": ["not a pattern"] }), json!({ "hosts": [] }), json!({ "strategy": 5 })] {
        let err = common::host().load_named(&plugins_dir(), &names, &|_| Some(bad.clone())).expect_err("bad settings");
        assert!(matches!(err, PluginError::Load { .. }), "{bad}: {err}");
    }
}

#[test]
fn app_bypass() {
    let names = ["app-bypass".to_owned()];
    let settings = |_: &str| Some(json!({ "apps": ["steam.exe", "Teams.exe"] }));
    let mut host = host();
    host.load_named(&plugins_dir(), &names, &settings).expect("load");
    let from = |app| ConnectionEvent { app: Some(app), ..tls("example.com") };
    assert_eq!(host.on_connection(&from("Steam.exe")), Decision::Pass);
    assert_eq!(host.on_connection(&from("teams.EXE")), Decision::Pass);
    assert_eq!(host.on_connection(&from("chrome.exe")), Decision::Default);
    assert_eq!(host.on_connection(&ConnectionEvent { app: None, ..tls("example.com") }), Decision::Default);

    let err = common::host().load_named(&plugins_dir(), &names, &|_| Some(json!({ "apps": "steam.exe" })));
    assert!(matches!(err, Err(PluginError::Load { .. })));
}

#[test]
fn result_log() {
    for settings in [None, Some(json!({ "successes": true }))] {
        let mut host = host();
        host.load_named(&plugins_dir(), &["result-log".to_owned()], &|_| settings.clone()).expect("load");
        assert!(host.wants_results() && !host.wants_connections());
        for success in [true, false] {
            host.on_result(&result_event("example.com", success));
            host.on_result(&fastdpi_plugin::ResultEvent {
                host: "x.org",
                app: None,
                strategy: None,
                success,
                reason: "timeout",
            });
        }
        assert!(host.plugins()[0].active, "result-log failed");
    }
}

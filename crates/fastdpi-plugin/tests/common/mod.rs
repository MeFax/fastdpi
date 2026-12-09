//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use fastdpi_plugin::{ConnectionEvent, Decision, PluginHost, PluginInfo, PluginLimits, ResultEvent};

pub fn event(host: Option<&str>) -> ConnectionEvent<'_> {
    ConnectionEvent {
        protocol: "tls",
        host,
        app: Some("chrome.exe"),
        pid: Some(4242),
        remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        remote_port: 443,
        local_port: 50123,
        strategy: Some("fake(ttl=auto) disorder(2)"),
        level: 1,
        payload_len: 517,
    }
}

pub fn result_event(host: &str, success: bool) -> ResultEvent<'_> {
    ResultEvent { host, app: Some("chrome.exe"), strategy: Some("split(1)"), success, reason: "server-hello" }
}

pub fn host() -> PluginHost {
    PluginHost::new(PluginLimits::default())
}

pub fn load(host: &mut PluginHost, source: &str) -> PluginInfo {
    host.load_source("test.lua", source, None).unwrap_or_else(|err| panic!("plugin failed to load: {err}"))
}

/// A plugin whose `on_connection` evaluates `body` (Lua statements ending in
/// `return <expr>`) and reports the value as the strategy text, so tests
/// can read values out of the sandbox.
pub fn probe_source(body: &str) -> String {
    format!(
        "return {{ name = 'probe', on_connection = function(ev)\n\
           local function run() {body}\n end\n\
           return {{ strategy = '=' .. tostring(run()) }}\n\
         end }}"
    )
}

/// Runs `body` in a fresh host and returns what it produced, or None if
/// the call failed.
pub fn probe(body: &str) -> Option<String> {
    let mut host = host();
    load(&mut host, &probe_source(body));
    match host.on_connection(&event(Some("example.com"))) {
        Decision::Strategy(s) => Some(s.strip_prefix('=').unwrap_or(&s).to_owned()),
        _ => None,
    }
}

/// Runs `f` and asserts it finished within `limit`.
pub fn timed<T>(limit: Duration, what: &str, f: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let value = f();
    let elapsed = started.elapsed();
    assert!(elapsed < limit, "{what} took {elapsed:?}");
    value
}

/// Runs `f` on a thread of its own and returns its value, failing if it
/// takes longer than `limit`. Unlike [`timed`], a call that never returns
/// fails the test instead of hanging it (its thread is left behind).
pub fn bounded<T: Send + 'static>(limit: Duration, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(limit) {
        Ok(value) => value,
        Err(RecvTimeoutError::Timeout) => panic!("{what} did not finish within {limit:?}"),
        Err(RecvTimeoutError::Disconnected) => panic!("{what} panicked"),
    }
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn temp_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fastdpi-plugin-tests").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

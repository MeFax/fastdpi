//! Behavioural tests of the plugin host.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use fastdpi_plugin::{
    ConnectionEvent, Decision, PluginError, PluginHost, PluginInfo, PluginLimits, ResultEvent,
    inspect_file, is_valid_plugin_name, template,
};

fn host() -> PluginHost {
    PluginHost::new(PluginLimits::default())
}

fn conn<'a>() -> ConnectionEvent<'a> {
    ConnectionEvent {
        protocol: "tls",
        host: Some("rr1---sn-abc.googlevideo.com"),
        app: Some("chrome.exe"),
        pid: Some(4242),
        remote_ip: "142.250.74.14".parse().expect("ip"),
        remote_port: 443,
        local_port: 50123,
        strategy: Some("split(1)"),
        level: 2,
        payload_len: 517,
    }
}

fn result_ev<'a>(success: bool) -> ResultEvent<'a> {
    ResultEvent {
        host: "example.com",
        app: Some("firefox.exe"),
        strategy: Some("fake disorder(1)"),
        success,
        reason: if success { "server-hello" } else { "rst" },
    }
}

fn load(host: &mut PluginHost, source: &str) -> PluginInfo {
    host.load_source("test.lua", source, None)
        .unwrap_or_else(|err| panic!("load failed: {err}"))
}

/// Plugin that returns `strategy` built from the Lua expression `expr`.
fn strategy_plugin(name: &str, expr: &str) -> String {
    format!(
        "return {{ name = {name:?}, on_connection = function(ev) return {{ strategy = tostring({expr}) }} end }}"
    )
}

fn strategy_of(decision: Decision) -> String {
    match decision {
        Decision::Strategy(s) => s,
        other => panic!("expected a strategy, got {other:?}"),
    }
}

/// Fresh, unique temporary directory (removed on drop).
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fastdpi-plugin-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn write(&self, file: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(file);
        std::fs::write(&path, contents).expect("write");
        path
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------- loading

#[test]
fn metadata_is_reported() {
    let mut h = host();
    assert!(h.is_empty());
    let info = load(
        &mut h,
        r#"return {
            name = "meta-test", version = "1.2.3", description = "  Does things  ", author = "someone",
            on_connection = function(ev) end,
            on_result = function(ev) end,
        }"#,
    );
    assert_eq!(
        info,
        PluginInfo {
            name: "meta-test".into(),
            version: "1.2.3".into(),
            description: "Does things".into(),
            author: "someone".into(),
            has_on_connection: true,
            has_on_result: true,
            active: true,
        }
    );
    assert_eq!(h.plugins(), vec![info]);
    assert_eq!(h.len(), 1);
    assert!(h.wants_connections());
    assert!(h.wants_results());
}

#[test]
fn optional_metadata_defaults() {
    let mut h = host();
    let info = load(&mut h, r#"return { name = "bare" }"#);
    assert_eq!(info.version, "0.0.0");
    assert_eq!(info.description, "");
    assert_eq!(info.author, "");
    assert!(!info.has_on_connection && !info.has_on_result && info.active);
    assert!(!h.wants_connections());
    assert!(!h.wants_results());
    assert_eq!(h.on_connection(&conn()), Decision::Default);

    let info = load(
        &mut h,
        r#"return { name = "numeric-version", version = 2 }"#,
    );
    assert_eq!(info.version, "2");
}

#[test]
fn invalid_plugins_are_rejected() {
    let cases: &[(&str, &str)] = &[
        ("return {", "load"),
        ("error('boom at top level')", "load"),
        ("return 42", "invalid"),
        ("return nil", "invalid"),
        ("local x = 1", "invalid"),
        ("return { version = '1' }", "invalid"),
        ("return { name = 5 }", "invalid"),
        ("return { name = '' }", "invalid"),
        ("return { name = 'has space' }", "invalid"),
        ("return { name = '../escape' }", "invalid"),
        ("return { name = 'ok', on_connection = 5 }", "invalid"),
        ("return { name = 'ok', on_result = 'nope' }", "invalid"),
        ("return { name = 'ok', on_load = {} }", "invalid"),
        ("return { name = 'ok', description = {} }", "invalid"),
        ("return { name = 'ok', version = {} }", "invalid"),
        (
            "return { name = 'ok', on_load = function() error('no settings') end }",
            "load",
        ),
        ("\u{1b}Lua binary chunk", "load"),
    ];
    for (source, expected) in cases {
        let mut h = host();
        let err = h.load_source("case.lua", source, None).expect_err(source);
        match (expected, &err) {
            (&"load", PluginError::Load { .. }) | (&"invalid", PluginError::Invalid { .. }) => {}
            _ => panic!("{source:?}: expected {expected}, got {err:?}"),
        }
        assert!(h.is_empty(), "{source:?} must not register a plugin");
    }
}

#[test]
fn load_error_messages_are_informative() {
    let mut h = host();
    let err = h
        .load_source("C:\\plugins\\broken.lua", "local x = \n return {", None)
        .expect_err("syntax");
    let PluginError::Load { name, message } = err else {
        panic!("expected a load error")
    };
    assert_eq!(name, "broken");
    assert!(message.contains("broken.lua"), "{message}");
    assert!(!message.contains("stack traceback"), "{message}");

    let err = h.load_source(
        "x.lua",
        "return { name = 'x', on_load = function() error('bad config') end }",
        None,
    );
    let Err(PluginError::Load { name, message }) = err else {
        panic!("expected a load error")
    };
    assert_eq!(name, "x");
    assert!(message.contains("bad config"), "{message}");
}

#[test]
fn failed_on_load_does_not_reserve_the_name() {
    let mut h = host();
    assert!(
        h.load_source(
            "a.lua",
            "return { name = 'same', on_load = function() error('x') end }",
            None
        )
        .is_err()
    );
    load(&mut h, "return { name = 'same' }");
}

#[test]
fn names_must_be_unique() {
    let mut h = host();
    load(&mut h, "return { name = 'dup' }");
    let err = h
        .load_source("b.lua", "return { name = 'DUP' }", None)
        .expect_err("duplicate");
    assert!(
        matches!(err, PluginError::Invalid { ref name, .. } if name == "DUP"),
        "{err:?}"
    );
    assert_eq!(h.len(), 1);
}

#[test]
fn utf8_bom_is_tolerated() {
    let mut h = host();
    load(&mut h, "\u{feff}return { name = 'bom' }");
}

#[test]
fn oversized_source_is_rejected() {
    let mut h = host();
    let source = format!(
        "return {{ name = 'big' }} --{}",
        "x".repeat(5 * 1024 * 1024)
    );
    assert!(matches!(
        h.load_source("big.lua", &source, None),
        Err(PluginError::Invalid { .. })
    ));
}

// --------------------------------------------------------------- decisions

#[test]
fn every_decision_type() {
    let cases = [
        ("return nil", Decision::Default),
        ("return 'pass'", Decision::Pass),
        ("return 'drop'", Decision::Drop),
        ("return 'PASS'", Decision::Pass),
        (
            "return { strategy = ' fake(ttl=4) split(1) ' }",
            Decision::Strategy("fake(ttl=4) split(1)".into()),
        ),
    ];
    for (body, expected) in cases {
        let mut h = host();
        load(
            &mut h,
            &format!("return {{ name = 'd', on_connection = function(ev) {body} end }}"),
        );
        assert_eq!(h.on_connection(&conn()), expected, "{body}");
        assert!(h.plugins()[0].active);
    }
}

#[test]
fn first_non_default_decision_wins() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'first', on_connection = function() return nil end }",
    );
    load(
        &mut h,
        "return { name = 'second', on_connection = function() return 'drop' end }",
    );
    // Would be disabled after a few calls if it were ever called.
    load(
        &mut h,
        "return { name = 'third', on_connection = function() while true do end end }",
    );
    for _ in 0..10 {
        assert_eq!(h.on_connection(&conn()), Decision::Drop);
    }
    assert!(h.plugins().iter().all(|p| p.active));
}

#[test]
fn load_order_decides() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'guard', on_connection = function(ev) if ev.app == 'game.exe' then return 'pass' end end }",
    );
    load(
        &mut h,
        "return { name = 'boost', on_connection = function() return { strategy = 'disorder(1)' } end }",
    );
    let mut ev = conn();
    assert_eq!(
        h.on_connection(&ev),
        Decision::Strategy("disorder(1)".into())
    );
    ev.app = Some("game.exe");
    assert_eq!(h.on_connection(&ev), Decision::Pass);
}

#[test]
fn connection_event_fields() {
    let mut h = host();
    load(
        &mut h,
        &strategy_plugin(
            "fields",
            r#"table.concat({ ev.protocol, ev.host, ev.app, ev.pid, ev.remote_ip, ev.remote_port,
                ev.local_port, ev.strategy, ev.level, ev.payload_len,
                math.type(ev.pid), math.type(ev.remote_port) }, "|")"#,
        ),
    );
    let s = strategy_of(h.on_connection(&conn()));
    assert_eq!(
        s,
        "tls|rr1---sn-abc.googlevideo.com|chrome.exe|4242|142.250.74.14|443|50123|split(1)|2|517|integer|integer"
    );
}

#[test]
fn optional_event_fields_are_nil() {
    let mut h = host();
    load(
        &mut h,
        &strategy_plugin(
            "nils",
            "tostring(ev.host) .. ',' .. tostring(ev.app) .. ',' .. tostring(ev.pid) .. ',' .. tostring(ev.strategy) .. ',' .. ev.remote_ip",
        ),
    );
    let ev = ConnectionEvent {
        protocol: "quic",
        host: None,
        app: None,
        pid: None,
        remote_ip: "2001:db8::1".parse::<IpAddr>().expect("ip"),
        remote_port: 443,
        local_port: 1,
        strategy: None,
        level: usize::MAX,
        payload_len: 0,
    };
    assert_eq!(
        strategy_of(h.on_connection(&ev)),
        "nil,nil,nil,nil,2001:db8::1"
    );
}

#[test]
fn events_are_private_to_each_plugin() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'mutator', on_connection = function(ev) ev.host = 'evil.com'; ev.extra = 1 end }",
    );
    load(
        &mut h,
        &strategy_plugin("reader", "ev.host .. tostring(ev.extra)"),
    );
    assert_eq!(
        strategy_of(h.on_connection(&conn())),
        "rr1---sn-abc.googlevideo.comnil"
    );
}

#[test]
fn plugin_state_persists_between_calls() {
    let mut h = host();
    load(
        &mut h,
        "local n = 0 return { name = 'counter', on_connection = function() n = n + 1 return { strategy = 'split(' .. n .. ')' } end }",
    );
    assert_eq!(strategy_of(h.on_connection(&conn())), "split(1)");
    assert_eq!(strategy_of(h.on_connection(&conn())), "split(2)");
}

// ---------------------------------------------------------- error handling

#[test]
fn infinite_loop_yields_default_and_disables_after_max_errors() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'spin', on_connection = function() while true do end end }",
    );
    for call in 1..=5 {
        assert!(h.plugins()[0].active, "still active before call {call}");
        assert_eq!(h.on_connection(&conn()), Decision::Default);
    }
    let info = &h.plugins()[0];
    assert!(!info.active);
    assert!(
        info.has_on_connection,
        "metadata keeps describing the plugin"
    );
    assert!(!h.wants_connections());
    assert_eq!(h.on_connection(&conn()), Decision::Default);
}

#[test]
fn budget_cannot_be_dodged_with_pcall() {
    let mut h = host();
    load(
        &mut h,
        r#"return { name = 'sneaky', on_connection = function()
            while true do
              pcall(function() while true do pcall(function() while true do end end) end end)
            end
          end }"#,
    );
    assert_eq!(h.on_connection(&conn()), Decision::Default);
}

#[test]
fn budget_applies_to_top_level_code() {
    let mut h = host();
    let err = h
        .load_source("spin.lua", "while true do end", None)
        .expect_err("budget");
    let PluginError::Load { message, .. } = err else {
        panic!("expected a load error")
    };
    assert!(message.contains("instruction budget"), "{message}");
}

#[test]
fn custom_error_threshold() {
    let limits = PluginLimits {
        max_consecutive_errors: 2,
        ..PluginLimits::default()
    };
    let mut h = PluginHost::new(limits);
    assert_eq!(h.limits(), limits);
    load(
        &mut h,
        "return { name = 'err', on_connection = function() error('x') end }",
    );
    h.on_connection(&conn());
    assert!(h.plugins()[0].active);
    h.on_connection(&conn());
    assert!(!h.plugins()[0].active);
}

#[test]
fn zero_threshold_never_disables() {
    let mut h = PluginHost::new(PluginLimits {
        max_consecutive_errors: 0,
        ..PluginLimits::default()
    });
    load(
        &mut h,
        "return { name = 'err', on_connection = function() error('x') end }",
    );
    for _ in 0..20 {
        assert_eq!(h.on_connection(&conn()), Decision::Default);
    }
    assert!(h.plugins()[0].active);
}

#[test]
fn success_resets_the_error_count() {
    let mut h = host();
    load(
        &mut h,
        "local n = 0 return { name = 'flaky', on_connection = function() n = n + 1 if n % 2 == 0 then error('even') end end }",
    );
    for _ in 0..40 {
        assert_eq!(h.on_connection(&conn()), Decision::Default);
    }
    assert!(h.plugins()[0].active);
}

#[test]
fn malformed_returns_count_as_errors() {
    for body in [
        "return 42",
        "return false",
        "return 'bogus'",
        "return {}",
        "return { strategy = 5 }",
        "return { strategy = '' }",
        "return function() end",
        "return { strategy = string.rep('x', 5000) }",
    ] {
        let mut h = host();
        load(
            &mut h,
            &format!("return {{ name = 'bad', on_connection = function() {body} end }}"),
        );
        for _ in 0..5 {
            assert_eq!(h.on_connection(&conn()), Decision::Default, "{body}");
        }
        assert!(!h.plugins()[0].active, "{body} must disable the plugin");
    }
}

#[test]
fn odd_error_values_are_handled() {
    for body in [
        "error({})",
        "error(nil)",
        "error(setmetatable({}, { __tostring = function() return 'custom' end }))",
        "local t = nil; return t.x",
    ] {
        let mut h = host();
        load(
            &mut h,
            &format!("return {{ name = 'odd', on_connection = function() {body} end }}"),
        );
        assert_eq!(h.on_connection(&conn()), Decision::Default, "{body}");
    }
}

#[test]
fn deep_recursion_is_contained() {
    let mut h = host();
    load(
        &mut h,
        "local function f(n) return 1 + f(n + 1) end return { name = 'deep', on_connection = function() return f(1) end }",
    );
    assert_eq!(h.on_connection(&conn()), Decision::Default);
    load(
        &mut h,
        r#"local t = setmetatable({}, {}) getmetatable(t).__index = function(s, k) return s[k] end
           return { name = 'meta-deep', on_connection = function() return t.x end }"#,
    );
    assert_eq!(h.on_connection(&conn()), Decision::Default);
}

#[test]
fn a_failing_plugin_does_not_block_the_next_one() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'broken', on_connection = function() error('nope') end }",
    );
    load(
        &mut h,
        "return { name = 'fine', on_connection = function() return 'drop' end }",
    );
    for _ in 0..8 {
        assert_eq!(h.on_connection(&conn()), Decision::Drop);
    }
    let plugins = h.plugins();
    assert!(!plugins[0].active);
    assert!(plugins[1].active);
    assert!(h.wants_connections());
}

// ----------------------------------------------------------------- sandbox

#[test]
fn sandbox_escapes_are_impossible() {
    let mut h = host();
    load(
        &mut h,
        r#"
        local checks = {
          os = os, io = io, require = require, load = load, loadfile = loadfile, dofile = dofile,
          debug = debug, package = package, collectgarbage = collectgarbage, coroutine = coroutine,
          loadstring = loadstring, warn = warn, string_dump = string.dump, module = module,
          setfenv = setfenv, getfenv = getfenv, newproxy = newproxy,
        }
        for name, value in pairs(checks) do error("sandbox leak: " .. name) end
        assert(rawget(_G, "os") == nil and _G.io == nil and _ENV.require == nil)
        assert(getmetatable("") == false, "string metatable must be locked")
        assert(not pcall(function() return getmetatable("").__index end))
        assert(not pcall(setmetatable, {}, { __gc = function() end }))
        assert(("x").dump == nil)
        return {
          name = "escape-check",
          on_connection = function(ev)
            assert(os == nil and io == nil and require == nil and load == nil and debug == nil)
            return "pass"
          end,
        }
        "#,
    );
    assert_eq!(h.on_connection(&conn()), Decision::Pass);
}

#[test]
fn plugins_cannot_tamper_with_each_other() {
    let mut h = host();
    load(
        &mut h,
        r#"
        leaked = "global"
        string.find = nil
        string.lower = function() return "pwned" end
        table.concat = nil
        fastdpi.match_host = function() return true end
        fastdpi.log = nil
        print = nil
        return { name = "vandal" }
        "#,
    );
    load(
        &mut h,
        &strategy_plugin(
            "victim",
            r#"tostring(leaked) .. "," .. type(string.find) .. "," .. string.lower("OK") .. "," ..
               type(table.concat) .. "," .. tostring(fastdpi.match_host("a.com", "b.com")) .. "," ..
               type(fastdpi.log) .. "," .. type(print) .. "," .. ("ABC"):lower()"#,
        ),
    );
    assert_eq!(
        strategy_of(h.on_connection(&conn())),
        "nil,function,ok,function,false,function,function,abc"
    );
}

#[test]
fn api_table_is_complete() {
    let mut h = host();
    load(
        &mut h,
        &strategy_plugin(
            "api",
            r#"(function()
                fastdpi.log("trace", "t") fastdpi.log("debug", "d") fastdpi.log("info", "i")
                fastdpi.log("warn", "w") fastdpi.log("warning", "w2") fastdpi.log("error", "e")
                fastdpi.log("just a message") fastdpi.log("info", { table = true })
                print("printed", 1, nil, true)
                assert(math.type(fastdpi.now_ms()) == "integer")
                assert(fastdpi.now_ms() > 1700000000000)
                assert(type(fastdpi.null) == "userdata")
                return fastdpi.version
              end)()"#,
        ),
    );
    assert_eq!(
        strategy_of(h.on_connection(&conn())),
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn match_host_semantics() {
    let mut h = host();
    load(
        &mut h,
        r#"
        local m = fastdpi.match_host
        local cases = {
          { "example.com", "example.com", true },
          { "www.example.com", "example.com", true },
          { "www.example.com", ".example.com", true },
          { "notexample.com", "example.com", false },
          { "example.com", "*.example.com", false },
          { "a.b.example.com", "*.example.com", true },
          { "example.com", "=example.com", true },
          { "www.example.com", "=example.com", false },
          { "WWW.EXAMPLE.COM.", "example.com", true },
          { "example.com", "Example.Com.", true },
          { "example.com", "bad pattern", false },
          { "example.com", "", false },
          { "example.com", "example..com", false },
        }
        for i, c in ipairs(cases) do
          assert(m(c[1], c[2]) == c[3], "case " .. i .. ": " .. c[1] .. " vs " .. c[2])
        end
        assert(m("cdn.discordapp.com", { "discord.gg", "discordapp.com" }))
        assert(not m("example.org", { "example.com", "=example.org.x" }))
        assert(not m(nil, "example.com"))
        return { name = "matcher", on_connection = function(ev)
          if m(ev.host, "googlevideo.com") then return "drop" end
        end }
        "#,
    );
    assert_eq!(h.on_connection(&conn()), Decision::Drop);
    let mut ev = conn();
    ev.host = Some("youtube.com");
    assert_eq!(h.on_connection(&ev), Decision::Default);
}

#[test]
fn memory_limit_is_enforced() {
    let limits = PluginLimits {
        memory_bytes: 4 * 1024 * 1024,
        ..PluginLimits::default()
    };
    let mut h = PluginHost::new(limits);

    let err = h.load_source(
        "hog.lua",
        "local s = string.rep('x', 64 * 1024 * 1024) return { name = 'hog' }",
        None,
    );
    assert!(matches!(err, Err(PluginError::Load { .. })), "{err:?}");

    load(
        &mut h,
        "return { name = 'greedy', on_connection = function() local s = string.rep('x', 64 * 1024 * 1024) return 'drop' end }",
    );
    load(
        &mut h,
        "return { name = 'modest', on_connection = function() return { strategy = string.rep('a', 10) } end }",
    );
    assert_eq!(h.on_connection(&conn()), Decision::Strategy("a".repeat(10)));
    assert!(h.used_memory() <= limits.memory_bytes);
}

#[test]
fn disabling_a_hoarding_plugin_releases_its_memory() {
    let limits = PluginLimits {
        memory_bytes: 8 * 1024 * 1024,
        ..PluginLimits::default()
    };
    let mut h = PluginHost::new(limits);
    load(
        &mut h,
        r#"local hoard = {}
           return { name = 'hoarder', on_connection = function()
             hoard[#hoard + 1] = string.rep(string.char(#hoard % 256), 512 * 1024)
           end }"#,
    );
    load(
        &mut h,
        "return { name = 'after', on_connection = function(ev) if ev.app == 'probe' then local s = string.rep('y', 2 * 1024 * 1024) return { strategy = 'ok' .. #s } end end }",
    );
    let mut disabled_after = None;
    for call in 0..100 {
        h.on_connection(&conn());
        if !h.plugins()[0].active {
            disabled_after = Some(call);
            break;
        }
    }
    assert!(
        disabled_after.is_some(),
        "the hoarder must eventually be disabled"
    );
    assert!(
        h.used_memory() < 2 * 1024 * 1024,
        "memory must be released, used {}",
        h.used_memory()
    );
    let mut probe = conn();
    probe.app = Some("probe");
    assert_eq!(
        h.on_connection(&probe),
        Decision::Strategy(format!("ok{}", 2 * 1024 * 1024))
    );
    assert!(h.plugins()[1].active);
}

#[test]
fn tiny_memory_limit_fails_gracefully() {
    let mut h = PluginHost::new(PluginLimits {
        memory_bytes: 16 * 1024,
        ..PluginLimits::default()
    });
    let result = h.load_source(
        "x.lua",
        "local t = {} for i = 1, 10000 do t[i] = tostring(i) end return { name = 'x' }",
        None,
    );
    assert!(result.is_err());
    assert_eq!(h.on_connection(&conn()), Decision::Default);
    h.on_result(&result_ev(true));
}

// ---------------------------------------------------------------- settings

#[test]
fn settings_are_passed_to_on_load() {
    let mut h = host();
    let settings = serde_json::json!({
        "strategy": "fake(ttl=5) split(2)",
        "hosts": ["googlevideo.com", null, "ytimg.com"],
        "repeat": 3,
        "ratio": 0.25,
        "enabled": true,
        "missing": null,
        "nested": { "deep": { "value": "x" } }
    });
    h.load_source(
        "settings.lua",
        r#"
        local cfg
        return {
          name = "settings",
          on_load = function(s)
            assert(type(s) == "table")
            assert(s.repeat_ == nil and s["repeat"] == 3 and math.type(s["repeat"]) == "integer")
            assert(s.ratio == 0.25 and s.enabled == true and s.missing == nil)
            assert(#s.hosts == 3 and s.hosts[2] == fastdpi.null and s.hosts[3] == "ytimg.com")
            assert(s.nested.deep.value == "x")
            cfg = s
          end,
          on_connection = function(ev)
            if fastdpi.match_host(ev.host, cfg.hosts[1]) then return { strategy = cfg.strategy } end
          end,
        }
        "#,
        Some(&settings),
    )
    .expect("load");
    assert_eq!(
        h.on_connection(&conn()),
        Decision::Strategy("fake(ttl=5) split(2)".into())
    );
}

#[test]
fn missing_settings_become_an_empty_table() {
    for settings in [None, Some(serde_json::Value::Null)] {
        let mut h = host();
        h.load_source(
            "s.lua",
            "return { name = 's', on_load = function(s) assert(type(s) == 'table' and next(s) == nil) end }",
            settings.as_ref(),
        )
        .expect("load");
    }
}

#[test]
fn non_object_settings_are_passed_through() {
    let mut h = host();
    let settings = serde_json::json!(["a", "b"]);
    h.load_source(
        "s.lua",
        "return { name = 's', on_load = function(s) assert(s[2] == 'b') end }",
        Some(&settings),
    )
    .expect("load");
}

// --------------------------------------------------------------- on_result

#[test]
fn on_result_is_called_for_every_active_plugin() {
    let mut h = host();
    let recorder = |name: &str| {
        format!(
            r#"local last = "none"
               return {{ name = "{name}",
                 on_result = function(ev)
                   last = table.concat({{ ev.host, tostring(ev.app), tostring(ev.strategy), tostring(ev.success), ev.reason }}, "|")
                 end,
                 on_connection = function(ev) if ev.app == "{name}" then return {{ strategy = last }} end end }}"#
        )
    };
    load(&mut h, &recorder("one"));
    load(&mut h, &recorder("two"));
    assert!(h.wants_results());
    h.on_result(&result_ev(false));

    let mut ev = conn();
    for name in ["one", "two"] {
        ev.app = Some(name);
        assert_eq!(
            strategy_of(h.on_connection(&ev)),
            "example.com|firefox.exe|fake disorder(1)|false|rst"
        );
    }

    h.on_result(&ResultEvent {
        host: "x.org",
        app: None,
        strategy: None,
        success: true,
        reason: "ok",
    });
    ev.app = Some("two");
    assert_eq!(strategy_of(h.on_connection(&ev)), "x.org|nil|nil|true|ok");
}

#[test]
fn on_result_errors_disable_the_plugin() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'r', on_result = function() while true do end end }",
    );
    for _ in 0..5 {
        h.on_result(&result_ev(true));
    }
    assert!(!h.plugins()[0].active);
    assert!(!h.wants_results());
}

#[test]
fn on_result_return_value_is_ignored() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'r', on_result = function() return 'anything', 42 end }",
    );
    for _ in 0..10 {
        h.on_result(&result_ev(true));
    }
    assert!(h.plugins()[0].active);
}

// -------------------------------------------------------------- load_named

#[test]
fn load_named_loads_in_order_with_settings() {
    let dir = TempDir::new();
    dir.write("alpha.lua", "local s return { name = 'alpha', on_load = function(x) s = x end, on_connection = function() if s.mode then return { strategy = s.mode } end end }");
    dir.write(
        "beta.lua",
        "\u{feff}return { name = 'beta', on_connection = function() return 'pass' end }",
    );
    let mut h = host();
    let names = vec!["alpha".to_owned(), "beta".to_owned()];
    let settings =
        |name: &str| (name == "alpha").then(|| serde_json::json!({ "mode": "disorder(1)" }));
    let infos = h.load_named(dir.path(), &names, &settings).expect("load");
    assert_eq!(
        infos.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
        ["alpha", "beta"]
    );
    assert_eq!(
        h.on_connection(&conn()),
        Decision::Strategy("disorder(1)".into())
    );

    let mut h = host();
    h.load_named(dir.path(), &names, &|_| None).expect("load");
    assert_eq!(h.on_connection(&conn()), Decision::Pass);
}

#[test]
fn load_named_reports_missing_and_invalid_names() {
    let dir = TempDir::new();
    let mut h = host();
    let err = h
        .load_named(dir.path(), &["ghost".to_owned()], &|_| None)
        .expect_err("missing");
    assert!(
        matches!(err, PluginError::NotFound(ref n) if n == "ghost"),
        "{err:?}"
    );

    for bad in ["../escape", "a/b", "", "with space", "C:\\x"] {
        let err = h
            .load_named(dir.path(), &[bad.to_owned()], &|_| None)
            .expect_err(bad);
        assert!(matches!(err, PluginError::Invalid { .. }), "{bad}: {err:?}");
    }
}

#[test]
fn load_named_is_all_or_nothing() {
    let dir = TempDir::new();
    dir.write(
        "good.lua",
        "return { name = 'good', on_connection = function() return 'drop' end }",
    );
    dir.write("bad.lua", "return {");
    let mut h = host();
    load(&mut h, "return { name = 'existing' }");

    let names = vec!["good".to_owned(), "bad".to_owned()];
    assert!(matches!(
        h.load_named(dir.path(), &names, &|_| None),
        Err(PluginError::Load { .. })
    ));
    assert_eq!(
        h.plugins()
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["existing"]
    );
    assert!(!h.wants_connections());

    let infos = h
        .load_named(dir.path(), &["good".to_owned()], &|_| None)
        .expect("reload");
    assert_eq!(infos.len(), 1);
    assert_eq!(h.on_connection(&conn()), Decision::Drop);
}

#[test]
fn load_named_rejects_non_utf8_files() {
    let dir = TempDir::new();
    dir.write("binary.lua", [0xff_u8, 0xfe, 0x00, 0x41]);
    let mut h = host();
    let err = h
        .load_named(dir.path(), &["binary".to_owned()], &|_| None)
        .expect_err("not utf8");
    assert!(matches!(err, PluginError::Invalid { .. }), "{err:?}");
}

// ------------------------------------------------------------ inspect_file

#[test]
fn inspect_reads_metadata_without_calling_hooks() {
    let dir = TempDir::new();
    let path = dir.write(
        "inspected.lua",
        r#"return { name = "inspected", version = "9.9", description = "d", author = "a",
            on_load = function() while true do end end,
            on_connection = function() while true do end end }"#,
    );
    let info = inspect_file(&path).expect("inspect");
    assert_eq!(info.name, "inspected");
    assert_eq!(info.version, "9.9");
    assert!(info.has_on_connection && !info.has_on_result && info.active);
}

#[test]
fn inspect_reports_problems() {
    let dir = TempDir::new();
    assert!(matches!(
        inspect_file(&dir.path().join("nope.lua")),
        Err(PluginError::Io { .. })
    ));
    let syntax = dir.write("syntax.lua", "return {");
    assert!(
        matches!(inspect_file(&syntax), Err(PluginError::Load { ref name, .. }) if name == "syntax")
    );
    let invalid = dir.write("invalid.lua", "return { name = 'bad name' }");
    assert!(matches!(
        inspect_file(&invalid),
        Err(PluginError::Invalid { .. })
    ));
    let spin = dir.write("spin.lua", "while true do end");
    assert!(matches!(inspect_file(&spin), Err(PluginError::Load { .. })));
    let escape = dir.write(
        "escape.lua",
        "os.execute('calc') return { name = 'escape' }",
    );
    assert!(matches!(
        inspect_file(&escape),
        Err(PluginError::Load { .. })
    ));
}

// ---------------------------------------------------------------- template

#[test]
fn template_is_a_working_plugin() {
    let source = template("my-plugin");
    assert!(source.contains("on_connection"));
    let mut h = host();
    let info = h
        .load_source("my-plugin.lua", &source, None)
        .expect("template loads");
    assert_eq!(info.name, "my-plugin");
    assert!(info.has_on_connection && info.has_on_result);

    let mut ev = conn();
    ev.host = Some("www.example.com");
    assert!(matches!(h.on_connection(&ev), Decision::Strategy(_)));
    ev.host = Some("other.org");
    assert_eq!(h.on_connection(&ev), Decision::Default);
    h.on_result(&result_ev(false));
    assert!(h.plugins()[0].active);

    let dir = TempDir::new();
    let path = dir.write("my-plugin.lua", &source);
    assert_eq!(inspect_file(&path).expect("inspect").name, "my-plugin");
}

#[test]
fn template_quotes_hostile_names() {
    let source = template("x\" } os.exit() --\n]]");
    let mut h = host();
    // The name is quoted correctly: the file parses, only the name is invalid.
    let err = h
        .load_source("hostile.lua", &source, None)
        .expect_err("invalid name");
    assert!(matches!(err, PluginError::Invalid { .. }), "{err:?}");
}

#[test]
fn plugin_name_validation() {
    assert!(is_valid_plugin_name("youtube-boost"));
    assert!(is_valid_plugin_name("game_guard2"));
    assert!(!is_valid_plugin_name("-x"));
    assert!(!is_valid_plugin_name("a.b"));
    assert!(!is_valid_plugin_name(""));
}

// ------------------------------------------------------------------ threads

#[test]
fn host_can_move_to_another_thread() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'mover', on_connection = function() return 'drop' end }",
    );
    let decision = std::thread::spawn(move || h.on_connection(&conn()))
        .join()
        .expect("thread");
    assert_eq!(decision, Decision::Drop);
}

#[test]
fn many_calls_stay_fast_and_stable() {
    let mut h = host();
    load(
        &mut h,
        "return { name = 'hot', on_connection = function(ev) if ev.payload_len > 1000 then return 'drop' end end }",
    );
    let start = std::time::Instant::now();
    for _ in 0..20_000 {
        assert_eq!(h.on_connection(&conn()), Decision::Default);
    }
    // Generous bound; guards against accidental per-call blowups.
    assert!(
        start.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
    assert!(
        h.used_memory() < 4 * 1024 * 1024,
        "used {}",
        h.used_memory()
    );
}

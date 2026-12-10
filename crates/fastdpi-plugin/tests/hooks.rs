//! Loading, metadata, every callback and every return shape.

mod common;

use std::net::{IpAddr, Ipv6Addr};

use common::{event, host, load, probe, result_event, temp_dir};
use fastdpi_plugin::{
    ConnectionEvent, Decision, PluginError, PluginHost, PluginLimits, inspect_file, is_valid_plugin_name, template,
};
use serde_json::json;

fn decision_for(on_connection: &str) -> Decision {
    let mut host = host();
    load(&mut host, &format!("return {{ name = 'p', on_connection = function(ev) {on_connection} end }}"));
    host.on_connection(&event(Some("example.com")))
}

#[test]
fn return_shapes() {
    assert_eq!(decision_for(""), Decision::Default);
    assert_eq!(decision_for("return nil"), Decision::Default);
    assert_eq!(decision_for("return false"), Decision::Default);
    assert_eq!(decision_for("return 'pass'"), Decision::Pass);
    assert_eq!(decision_for("return 'drop'"), Decision::Drop);
    assert_eq!(
        decision_for("return { strategy = 'split(1) fake(ttl=4)' }"),
        Decision::Strategy("split(1) fake(ttl=4)".into())
    );
    assert_eq!(decision_for("return { strategy = ' split(1)\\n' }"), Decision::Strategy("split(1)".into()));
    // Only the first return value counts.
    assert_eq!(decision_for("return 'drop', 'pass'"), Decision::Drop);
}

#[test]
fn try_on_connection_reports_the_first_error() {
    let mut host = host();
    load(&mut host, "return { name = 'broken', on_connection = function(ev) error('boom') end }");
    load(&mut host, "return { name = 'later', on_connection = function(ev) return 'drop' end }");
    let err = host.try_on_connection(&event(Some("example.com"))).unwrap_err();
    assert!(err.starts_with("broken: ") && err.contains("boom"), "{err}");
    // A wrong return shape is an error too.
    let mut host = host_with("return 'bogus'");
    assert!(host.try_on_connection(&event(Some("example.com"))).is_err());
    // Errors seen this way do not count towards disabling the plugin.
    for _ in 0..10 {
        assert!(host.try_on_connection(&event(Some("example.com"))).is_err());
    }
    assert!(host.plugins()[0].active);

    let mut host = host_with("return 'pass'");
    assert_eq!(host.try_on_connection(&event(Some("example.com"))), Ok(Decision::Pass));
    let mut host = host_with("return nil");
    assert_eq!(host.try_on_connection(&event(Some("example.com"))), Ok(Decision::Default));
}

fn host_with(on_connection: &str) -> PluginHost {
    let mut host = host();
    load(&mut host, &format!("return {{ name = 'p', on_connection = function(ev) {on_connection} end }}"));
    host
}

#[test]
fn malformed_returns_yield_default_and_count_as_failures() {
    for body in [
        "return 'bogus'",
        "return 'PASS'",
        "return true",
        "return 42",
        "return {}",
        "return { strategy = '' }",
        "return { strategy = '   ' }",
        "return { strategy = 7 }",
        "return { action = 'pass' }",
        "return print",
        "error('boom')",
        "error({ code = 1 })",
        "error()",
        "local x = nil; return x.field",
    ] {
        let mut host = host();
        load(&mut host, &format!("return {{ name = 'p', on_connection = function(ev) {body} end }}"));
        for i in 1..=5 {
            assert_eq!(host.on_connection(&event(None)), Decision::Default, "{body}");
            assert_eq!(host.plugins()[0].active, i < 5, "{body} after {i} calls");
        }
        assert!(!host.wants_connections(), "{body}");
    }
}

#[test]
fn ev_fields_reach_on_connection() {
    let mut host = host();
    load(
        &mut host,
        r#"return { name = 'fields', on_connection = function(ev)
          local parts = {}
          for _, key in ipairs({ "protocol", "host", "app", "pid", "remote_ip", "remote_port",
                                 "local_port", "strategy", "level", "payload_len" }) do
            local v = ev[key]
            parts[#parts + 1] = key .. "=" .. tostring(v) .. ":" .. (math.type(v) or type(v))
          end
          return { strategy = table.concat(parts, " ") }
        end }"#,
    );
    let Decision::Strategy(text) = host.on_connection(&event(Some("Example.COM"))) else { panic!("no report") };
    assert_eq!(
        text,
        "protocol=tls:string host=Example.COM:string app=chrome.exe:string pid=4242:integer \
         remote_ip=203.0.113.7:string remote_port=443:integer local_port=50123:integer \
         strategy=fake(ttl=auto) disorder(2):string level=1:integer payload_len=517:integer"
    );

    let bare = ConnectionEvent {
        protocol: "quic",
        host: None,
        app: None,
        pid: None,
        remote_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        remote_port: 443,
        local_port: 1,
        strategy: None,
        level: 0,
        payload_len: 0,
    };
    let Decision::Strategy(text) = host.on_connection(&bare) else { panic!("no report") };
    assert_eq!(
        text,
        "protocol=quic:string host=nil:nil app=nil:nil pid=nil:nil remote_ip=2001:db8::1:string \
         remote_port=443:integer local_port=1:integer strategy=nil:nil level=0:integer payload_len=0:integer"
    );
}

#[test]
fn first_non_default_decision_wins_in_load_order() {
    let mut host = host();
    load(&mut host, "calls = 0 return { name = 'a', on_connection = function() return nil end }");
    load(&mut host, "return { name = 'b', on_connection = function() return 'drop' end }");
    load(&mut host, "return { name = 'c', on_connection = function() error('must not be called') end }");
    for _ in 0..10 {
        assert_eq!(host.on_connection(&event(None)), Decision::Drop);
    }
    assert!(host.plugins().iter().all(|p| p.active), "c was called");
}

#[test]
fn a_failing_plugin_does_not_stop_the_next_one() {
    let mut host = host();
    load(&mut host, "return { name = 'broken', on_connection = function() error('x') end }");
    load(&mut host, "return { name = 'works', on_connection = function() return 'pass' end }");
    assert_eq!(host.on_connection(&event(None)), Decision::Pass);
}

#[test]
fn success_resets_the_failure_count() {
    let mut host = host();
    load(
        &mut host,
        "local n = 0 return { name = 'flaky', on_connection = function()\n\
           n = n + 1 if n % 2 == 0 then error('every other call') end\n\
         end }",
    );
    for _ in 0..50 {
        host.on_connection(&event(None));
    }
    assert!(host.plugins()[0].active);
}

#[test]
fn the_failure_limit_is_configurable() {
    let limits = PluginLimits { max_consecutive_errors: 2, ..PluginLimits::default() };
    let mut host = PluginHost::new(limits);
    load(&mut host, "return { name = 'p', on_connection = function() error('x') end, on_result = function() end }");
    assert!(host.wants_connections() && host.wants_results());
    host.on_connection(&event(None));
    assert!(host.plugins()[0].active);
    host.on_connection(&event(None));
    let info = &host.plugins()[0];
    assert!(!info.active);
    // Disabling removes every hook, not just the one that failed.
    assert!(!host.wants_connections() && !host.wants_results());
    assert!(info.has_on_connection && info.has_on_result, "metadata keeps what the plugin declared");
}

#[test]
fn a_small_instruction_budget_is_enforced() {
    let limits = PluginLimits { instructions_per_call: 1000, ..PluginLimits::default() };
    let mut host = PluginHost::new(limits);
    load(
        &mut host,
        "return { name = 'p', on_connection = function(ev)\n\
           if ev.host == 'heavy' then for i = 1, 100000 do end end\n\
           return 'pass'\n\
         end }",
    );
    assert_eq!(host.on_connection(&event(Some("light"))), Decision::Pass);
    assert_eq!(host.on_connection(&event(Some("heavy"))), Decision::Default);
    assert_eq!(host.on_connection(&event(Some("light"))), Decision::Pass);
}

#[test]
fn on_result_receives_its_fields() {
    let mut host = host();
    load(
        &mut host,
        r#"local last = "none"
        return { name = 'r',
          on_result = function(ev)
            last = table.concat({ ev.host, tostring(ev.success), ev.reason, tostring(ev.strategy), tostring(ev.app) }, "|")
          end,
          on_connection = function() return { strategy = last } end,
        }"#,
    );
    assert!(host.wants_results());
    host.on_result(&result_event("example.com", true));
    assert_eq!(
        host.on_connection(&event(None)),
        Decision::Strategy("example.com|true|server-hello|split(1)|chrome.exe".into())
    );
    host.on_result(&fastdpi_plugin::ResultEvent {
        host: "x.org",
        app: None,
        strategy: None,
        success: false,
        reason: "rst",
    });
    assert_eq!(host.on_connection(&event(None)), Decision::Strategy("x.org|false|rst|nil|nil".into()));
}

#[test]
fn on_result_failures_disable_the_plugin() {
    let mut host = host();
    load(&mut host, "return { name = 'r', on_result = function() error('x') end }");
    for _ in 0..5 {
        host.on_result(&result_event("example.com", false));
    }
    assert!(!host.plugins()[0].active);
    assert!(!host.wants_results());
}

#[test]
fn on_load_receives_settings() {
    let source = r#"local got
        return { name = 'cfg',
          on_load = function(s)
            got = string.format("%s %s %s %s %s %d", type(s), tostring(s.flag), tostring(s.level), s.list and s.list[2] or "-",
                                s.nested and s.nested.key or "-", #(s.list or {}))
          end,
          on_connection = function() return { strategy = got } end,
        }"#;
    let mut host = host();
    let settings = json!({ "flag": true, "level": 3, "list": ["a", "b"], "nested": { "key": "v" } });
    host.load_source("cfg.lua", source, Some(&settings)).expect("load");
    assert_eq!(host.on_connection(&event(None)), Decision::Strategy("table true 3 b v 2".into()));

    let mut host = common::host();
    host.load_source("cfg.lua", source, None).expect("load");
    assert_eq!(host.on_connection(&event(None)), Decision::Strategy("table nil nil - - 0".into()));
}

#[test]
fn on_load_failures_fail_the_load() {
    let mut host = host();
    let err = host
        .load_source("x.lua", "return { name = 'x', on_load = function() error('bad settings') end }", None)
        .expect_err("on_load error");
    match &err {
        PluginError::Load { name, message } => {
            assert_eq!(name, "x");
            assert!(message.contains("on_load") && message.contains("bad settings"), "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(host.plugins().is_empty());
    // The name is free again.
    load(&mut host, "return { name = 'x' }");
}

#[test]
fn metadata_is_reported() {
    let mut host = host();
    let info = load(
        &mut host,
        "return { name = 'meta', version = 1.5, description = 'desc', author = 'me', on_result = function() end }",
    );
    assert_eq!(info.name, "meta");
    assert_eq!(info.version, "1.5");
    assert_eq!(info.description, "desc");
    assert_eq!(info.author, "me");
    assert!(!info.has_on_connection && info.has_on_result && info.active);
    assert_eq!(host.plugins(), vec![info]);
    assert!(!host.wants_connections());

    let minimal = load(&mut host, "return { name = 'min' }");
    assert_eq!((minimal.version.as_str(), minimal.description.as_str(), minimal.author.as_str()), ("", "", ""));
}

#[test]
fn invalid_plugins_are_rejected() {
    let cases = [
        ("return 42", "must return a table"),
        ("return nil", "must return a table"),
        ("", "must return a table"),
        ("return {}", "'name'"),
        ("return { name = 42 }", "'name'"),
        ("return { name = '' }", "'name'"),
        ("return { name = 'has space' }", "'name'"),
        ("return { name = '../evil' }", "'name'"),
        ("return { name = 'ok', version = {} }", "'version'"),
        ("return { name = 'ok', author = true }", "'author'"),
        ("return { name = 'ok', on_connection = 'nope' }", "'on_connection'"),
        ("return { name = 'ok', on_load = {} }", "'on_load'"),
    ];
    for (source, expected) in cases {
        let err = host().load_source("bad.lua", source, None).expect_err(source);
        assert!(matches!(err, PluginError::Invalid { .. }), "{source}: {err:?}");
        assert!(err.to_string().contains(expected), "{source}: {err}");
    }
}

#[test]
fn load_errors_name_the_origin_and_line() {
    let err = host().load_source("broken.lua", "return {\n  name = 'x',,\n}", None).expect_err("syntax");
    assert!(
        matches!(&err, PluginError::Load { name, message } if name == "broken.lua" && message.contains("broken.lua:2:")),
        "{err}"
    );

    let err = host().load_source("rt.lua", "local a\nlocal b = a.field\nreturn {}", None).expect_err("runtime");
    assert!(err.to_string().contains("rt.lua:2:"), "{err}");
}

#[test]
fn duplicate_names_are_refused() {
    let mut host = host();
    load(&mut host, "return { name = 'twin' }");
    let err = host.load_source("again.lua", "return { name = 'twin' }", None).expect_err("duplicate");
    assert!(matches!(err, PluginError::Invalid { ref name, .. } if name == "twin"), "{err}");
    assert_eq!(host.plugins().len(), 1);
}

#[test]
fn bom_and_shebang_lines_are_tolerated() {
    let mut host = host();
    load(&mut host, "\u{feff}return { name = 'bom' }");
    load(&mut host, "#!/usr/bin/env lua\nreturn { name = 'shebang' }");
    assert_eq!(host.plugins().len(), 2);
}

#[test]
fn match_host_uses_hostlist_semantics() {
    let cases = [
        ("'www.example.com', 'example.com'", "true"),
        ("'example.com', '.example.com'", "true"),
        ("'badexample.com', 'example.com'", "false"),
        ("'example.com', '*.example.com'", "false"),
        ("'a.example.com', '*.example.com'", "true"),
        ("'example.com', '=example.com'", "true"),
        ("'www.example.com', '=example.com'", "false"),
        ("'WWW.EXAMPLE.COM.', 'example.com'", "true"),
        ("'shop.xn--bcher-kva.de', 'bücher.de'", "true"),
        ("nil, 'example.com'", "false"),
        ("'not a host', 'example.com'", "false"),
    ];
    for (args, expected) in cases {
        assert_eq!(probe(&format!("return fastdpi.match_host({args})")).as_deref(), Some(expected), "{args}");
    }
    // An invalid pattern is a mistake worth hearing about.
    let message = probe("return select(2, pcall(fastdpi.match_host, 'a.com', '*bad*'))").expect("pcall result");
    assert!(message.contains("invalid host pattern"), "{message}");
    assert!(probe("return fastdpi.match_host('a.com')").is_none(), "missing pattern raises");
    assert!(probe("return fastdpi.match_host(42, 'a.com')").is_none(), "non-string host raises");
}

#[test]
fn logging_and_the_rest_of_the_api() {
    let body = r#"
        fastdpi.log("info", "plain")
        fastdpi.log("WARN", 42)
        fastdpi.log("error", setmetatable({}, { __tostring = function() return "custom" end }))
        fastdpi.log("debug", nil)
        fastdpi.log("trace", "x")
        fastdpi.log("bogus-level", "still logged")
        fastdpi.log("single argument")
        fastdpi.log()
        print("printed", 1, nil, true)
        for i = 1, 1000 do fastdpi.log("info", "flood " .. i) end
        fastdpi.log("info", "line\nbreak")
        return math.type(fastdpi.now_ms()) .. " " .. fastdpi.version
    "#;
    let expected = format!("integer {}", env!("CARGO_PKG_VERSION"));
    assert_eq!(probe(body).as_deref(), Some(expected.as_str()));

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64;
    let reported: i64 = probe("return fastdpi.now_ms()").expect("now_ms").parse().expect("integer");
    assert!((reported - now).abs() < 60_000, "now_ms is {reported}, clock says {now}");
}

#[test]
fn load_named_loads_in_order_with_settings() {
    let dir = temp_dir("load-named");
    std::fs::write(dir.join("first.lua"), "local s return { name = 'first', on_load = function(x) s = x.word end, on_connection = function() if s then return { strategy = s } end end }").expect("write");
    std::fs::write(dir.join("second.lua"), "return { name = 'second', on_connection = function() return 'drop' end }")
        .expect("write");
    let names = vec!["first".to_owned(), "second".to_owned()];
    let settings = |name: &str| (name == "first").then(|| json!({ "word": "from-settings" }));

    let mut host = host();
    let infos = host.load_named(&dir, &names, &settings).expect("load");
    assert_eq!(infos.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["first", "second"]);
    assert_eq!(host.on_connection(&event(None)), Decision::Strategy("from-settings".into()));

    let mut host = common::host();
    host.load_named(&dir, &names, &|_| None).expect("load");
    assert_eq!(host.on_connection(&event(None)), Decision::Drop);
}

#[test]
fn load_named_is_all_or_nothing() {
    let dir = temp_dir("load-named-errors");
    std::fs::write(dir.join("good.lua"), "return { name = 'good' }").expect("write");
    std::fs::write(dir.join("broken.lua"), "return { name = ").expect("write");
    std::fs::write(dir.join("latin1.lua"), b"-- caf\xe9\nreturn { name = 'latin1' }").expect("write");
    let mut host = host();

    let err = host.load_named(&dir, &["good".into(), "missing".into()], &|_| None).expect_err("missing");
    assert!(matches!(&err, PluginError::NotFound(name) if name == "missing"), "{err:?}");
    assert!(host.plugins().is_empty(), "good was rolled back");

    let err = host.load_named(&dir, &["good".into(), "broken".into()], &|_| None).expect_err("broken");
    assert!(matches!(&err, PluginError::Load { name, .. } if name == "broken"), "{err:?}");
    assert!(host.plugins().is_empty());

    for bad in ["../good", "good.lua", "", "a b"] {
        let err = host.load_named(&dir, &[bad.to_owned()], &|_| None).expect_err(bad);
        assert!(matches!(err, PluginError::Invalid { .. }), "{bad}: {err:?}");
    }
    let err = host.load_named(&dir, &["latin1".into()], &|_| None).expect_err("not UTF-8");
    assert!(err.to_string().contains("UTF-8"), "{err}");

    // Loaded plugins from earlier calls stay.
    host.load_named(&dir, &["good".into()], &|_| None).expect("good");
    let _ = host.load_named(&dir, &["broken".into()], &|_| None);
    assert_eq!(host.plugins().len(), 1);
}

/// `load_named_with` reads every file through the reader it is given (the
/// engine's checks the handle it reads from): what the reader returns is
/// what runs, what it refuses is not loaded, and its `NotFound` and the size
/// limit are reported as for plain reads.
#[test]
fn load_named_with_reads_through_the_reader() {
    let dir = temp_dir("load-named-with");
    std::fs::write(dir.join("one.lua"), "return { name = 'one', on_connection = function() return 'drop' end }")
        .expect("write");
    let checked = dir.join("one.lua");
    let read = |path: &std::path::Path| -> std::io::Result<Vec<u8>> {
        if path == checked {
            Ok(b"return { name = 'one', on_connection = function() return 'pass' end }".to_vec())
        } else if path.file_name().is_some_and(|n| n == "big.lua") {
            Ok(vec![b' '; 1024 * 1024 + 1])
        } else if path.file_name().is_some_and(|n| n == "gone.lua") {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        } else {
            Err(std::io::Error::other("refused by the reader"))
        }
    };
    let mut host = host();
    host.load_named_with(&dir, &["one".into()], &|_| None, &read).expect("load");
    assert_eq!(host.on_connection(&event(None)), Decision::Pass, "the reader's contents run");

    let mut host = common::host();
    std::fs::write(dir.join("two.lua"), "return { name = 'two' }").expect("write");
    let err = host.load_named_with(&dir, &["two".into()], &|_| None, &read).expect_err("refused");
    assert!(matches!(&err, PluginError::Io { source, .. } if source.to_string().contains("refused")), "{err:?}");
    let err = host.load_named_with(&dir, &["gone".into()], &|_| None, &read).expect_err("missing");
    assert!(matches!(&err, PluginError::NotFound(name) if name == "gone"), "{err:?}");
    let err = host.load_named_with(&dir, &["big".into()], &|_| None, &read).expect_err("too large");
    assert!(matches!(&err, PluginError::Invalid { .. }) && err.to_string().contains("larger"), "{err}");
    assert!(host.plugins().is_empty());
}

#[test]
fn inspect_file_reads_metadata_without_running_hooks() {
    let dir = temp_dir("inspect");
    let path = dir.join("meta.lua");
    std::fs::write(
        &path,
        "return { name = 'meta', version = '2.0', on_load = function() error('not called') end, on_connection = function() end }",
    )
    .expect("write");
    let info = inspect_file(&path).expect("inspect");
    assert_eq!((info.name.as_str(), info.version.as_str()), ("meta", "2.0"));
    assert!(info.has_on_connection && !info.has_on_result && info.active);

    assert!(matches!(inspect_file(&dir.join("nope.lua")), Err(PluginError::NotFound(_))));
    std::fs::write(dir.join("loop.lua"), "while true do end").expect("write");
    let err = common::timed(std::time::Duration::from_secs(3), "inspect loop", || inspect_file(&dir.join("loop.lua")));
    assert!(matches!(err, Err(PluginError::Load { .. })));
}

#[test]
fn the_template_is_a_working_plugin() {
    let mut host = host();
    let info = host.load_source("my-plugin.lua", &template("my-plugin"), None).expect("template loads");
    assert_eq!(info.name, "my-plugin");
    assert!(info.has_on_connection && !info.has_on_result);
    assert_eq!(host.on_connection(&event(Some("example.com"))), Decision::Default);
    assert!(host.plugins()[0].active);

    // Odd names still produce valid Lua; the name check then reports them.
    for name in ["quote\"name", "new\nline", "back\\slash]]"] {
        let err = host.load_source("odd.lua", &template(name), None).expect_err(name);
        assert!(matches!(err, PluginError::Invalid { .. }), "{name:?}: {err}");
    }
    assert!(is_valid_plugin_name("my-plugin"));
}

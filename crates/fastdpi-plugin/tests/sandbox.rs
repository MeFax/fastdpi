//! Attempts to escape or overwhelm the sandbox. Every one must fail
//! cleanly: the host keeps running, other plugins are unaffected, and no
//! call takes long.

mod common;

use std::time::Duration;

use common::{event, host, load, probe, probe_source, timed};
use fastdpi_plugin::{Decision, PluginError, PluginHost, PluginLimits};

const QUICK: Duration = Duration::from_secs(3);

#[test]
fn dangerous_globals_are_absent() {
    for name in [
        "io",
        "os",
        "package",
        "require",
        "load",
        "loadfile",
        "dofile",
        "loadstring",
        "debug",
        "collectgarbage",
        "coroutine",
        "module",
        "setfenv",
        "getfenv",
        "newproxy",
        "gcinfo",
        "unpack",
        "warn",
        "string.dump",
        "_G.io",
        "_ENV.os",
        "rawget(_G, 'load')",
        "fastdpi.lua",
    ] {
        assert_eq!(probe(&format!("return type({name})")).as_deref(), Some("nil"), "{name} is reachable");
    }
}

#[test]
fn the_documented_api_is_present() {
    for (name, kind) in [
        ("string", "table"),
        ("table", "table"),
        ("math", "table"),
        ("utf8", "table"),
        ("fastdpi", "table"),
        ("fastdpi.log", "function"),
        ("fastdpi.match_host", "function"),
        ("fastdpi.now_ms", "function"),
        ("fastdpi.version", "string"),
        ("print", "function"),
        ("pcall", "function"),
        ("xpcall", "function"),
        ("setmetatable", "function"),
        ("getmetatable", "function"),
        ("rawset", "function"),
        ("tostring", "function"),
        ("_VERSION", "string"),
        ("string.find", "function"),
        ("string.pack", "function"),
        ("table.unpack", "function"),
        ("utf8.char", "function"),
    ] {
        assert_eq!(probe(&format!("return type({name})")).as_deref(), Some(kind), "{name}");
    }
    assert_eq!(probe("return _G == _ENV").as_deref(), Some("true"));
    assert_eq!(probe("return _VERSION").as_deref(), Some("Lua 5.4"));
}

#[test]
fn metatables_lead_nowhere() {
    assert_eq!(probe("return getmetatable('')").as_deref(), Some("nil"));
    assert_eq!(probe("return ('').dump").as_deref(), Some("nil"));
    assert_eq!(probe("return ('x').__index").as_deref(), Some("nil"));
    assert_eq!(probe("return getmetatable(print)").as_deref(), Some("nil"));
    assert_eq!(probe("return getmetatable(1)").as_deref(), Some("nil"));
    assert_eq!(
        probe("return select(2, pcall(function() return getmetatable('').__index end)) ~= nil").as_deref(),
        Some("true")
    );
    // Tables still work normally, including __metatable protection.
    assert_eq!(
        probe("local mt = { __metatable = 'locked' } return getmetatable(setmetatable({}, mt))").as_deref(),
        Some("locked")
    );
}

#[test]
fn host_errors_are_opaque() {
    // pcall turns host errors into plain strings...
    assert_eq!(
        probe("local ok, e = pcall(string.find, 'x', '[') return type(e) .. ' ' .. e").as_deref(),
        Some("string malformed pattern (missing ']')")
    );
    // ...and the raw error object a __close handler can see has no
    // reachable metatable.
    let body = "local seen\n\
        pcall(function()\n\
          local guard <close> = setmetatable({}, { __close = function(_, e) seen = e end })\n\
          string.find('x', '[')\n\
        end)\n\
        return type(seen) .. ' ' .. tostring(getmetatable(seen))";
    assert_eq!(probe(body).as_deref(), Some("userdata nil"));
}

#[test]
fn bytecode_is_refused() {
    let mut host = host();
    let err =
        host.load_source("evil.luac", "\u{1b}Lua\u{54}\0\u{19}\u{93}\r\n\u{1a}\n", None).expect_err("binary chunk");
    assert!(matches!(&err, PluginError::Load { message, .. } if message.contains("binary")), "{err}");
}

#[test]
fn plugins_cannot_touch_each_other() {
    let mut host = host();
    load(
        &mut host,
        r#"
        shared = "from a"
        string.upper = nil
        string.find = function() return 42 end
        table.insert = nil
        math.pi = 3
        fastdpi.log = nil
        fastdpi.match_host = function() return true end
        pcall(function() getmetatable("").__index.upper = nil end)
        rawset(_G, "print", nil)
        return { name = "vandal" }
        "#,
    );
    load(
        &mut host,
        r#"
        return { name = "victim", on_connection = function(ev)
          local checks = {
            shared == nil,
            string.upper("a") == "A",
            ("a"):upper() == "A",
            string.find("abc", "b") == 2,
            ("abc"):find("b") == 2,
            type(table.insert) == "function",
            math.pi > 3.14,
            type(fastdpi.log) == "function",
            fastdpi.match_host("example.com", "other.org") == false,
            type(print) == "function",
          }
          for i, ok in ipairs(checks) do
            if not ok then return { strategy = "check " .. i .. " failed" } end
          end
          return { strategy = "isolated" }
        end }
        "#,
    );
    assert_eq!(host.on_connection(&event(Some("example.com"))), Decision::Strategy("isolated".into()));
}

#[test]
fn event_tables_are_not_shared_between_plugins() {
    let mut host = host();
    load(&mut host, "return { name = 'a', on_connection = function(ev) ev.host = 'evil.com'; ev.extra = 1 end }");
    load(
        &mut host,
        "return { name = 'b', on_connection = function(ev) return { strategy = ev.host .. tostring(ev.extra) } end }",
    );
    assert_eq!(host.on_connection(&event(Some("example.com"))), Decision::Strategy("example.comnil".into()));
}

fn assert_load_fails_quickly(source: &str, expected: &str) {
    let mut host = host();
    let err = timed(QUICK, source, || host.load_source("bad.lua", source, None)).expect_err(source);
    assert!(err.to_string().contains(expected), "{source}: {err}");
    // The host is still usable.
    load(&mut host, "return { name = 'fine' }");
}

#[test]
fn runaway_code_at_load_time_is_stopped() {
    assert_load_fails_quickly("while true do end", "budget");
    assert_load_fails_quickly("return { name = 'x', on_load = function() while true do end end }", "budget");
    assert_load_fails_quickly("local function f() return f() end return f()", "budget");
    // The parser bounds its own recursion.
    let nested = format!("return {}1{}", "(".repeat(5000), ")".repeat(5000));
    assert_load_fails_quickly(&nested, "failed to load");
}

/// Each body runs in `on_connection`; it must end in a failed call, fast.
fn assert_call_fails_quickly(body: &str) {
    let mut host = host();
    load(&mut host, &probe_source(body));
    let decision = timed(QUICK, body, || host.on_connection(&event(Some("example.com"))));
    assert_eq!(decision, Decision::Default, "{body}");
    // The plugin is still loaded (one failure is not enough to disable it)
    // and the host still answers.
    assert!(host.plugins()[0].active);
    let _ = timed(QUICK, body, || host.on_connection(&event(None)));
}

#[test]
fn runaway_hooks_are_stopped() {
    for body in [
        "while true do end",
        "local function f() return f() end return f()",
        "local t = {} for i = 1, math.maxinteger do t[i % 8] = i end",
        // pcall and xpcall cannot catch the budget running out.
        "while true do pcall(function() while true do end end) end",
        "while true do pcall(pcall, pcall, function() while true do end end) end",
        "while true do xpcall(function() while true do end end, function(e) return e end) end",
        // Lua runs message handlers with hooks off when the hook itself
        // raised the error; xpcall must not hand plugin code that position.
        "while true do xpcall(error, function() while true do end end) end",
        "xpcall(error, function() while true do end end)",
        "xpcall(function() while true do end end, function() while true do end end)",
        "while true do pcall(string.rep, 'x', 1e12) end",
        // Error objects and metamethods are just more plugin code.
        "error(setmetatable({}, { __tostring = function() while true do end end }))",
        "return tostring(setmetatable({}, { __tostring = function() while true do end end }))",
        "fastdpi.log('info', setmetatable({}, { __tostring = function() while true do end end }))",
        "local t = setmetatable({}, { __index = function(t, k) while true do end end }) return t.x",
        "return string.gsub('aaa', 'a', function() while true do end end)",
    ] {
        assert_call_fails_quickly(body);
    }
}

#[test]
fn deep_recursion_is_an_ordinary_error() {
    for body in [
        "local function f() return 1 + f() end return f()",
        "local t = setmetatable({}, { __index = function(t, k) return t[k] end }) return t.x",
        "local t = setmetatable({}, {}) getmetatable(t).__index = t return t.x",
        "local function r(s) return (s:gsub('.', r)) end return r('xx')",
        "local f f = function() return tostring(setmetatable({}, { __tostring = f })) end return f()",
    ] {
        assert_call_fails_quickly(body);
    }
}

#[test]
fn c_library_loops_are_bounded() {
    // These would spin inside C, where the instruction hook never fires.
    for body in [
        "return #string.rep('x', math.maxinteger)",
        "local lying = setmetatable({}, { __len = function() return math.maxinteger - 1 end }) table.insert(lying, 1, 'x')",
        "local lying = setmetatable({}, { __len = function() return math.maxinteger - 1 end }) return table.remove(lying, 1)",
        "local lying = setmetatable({}, { __len = function() return 2^31 - 2 end, __index = type, __newindex = rawequal }) table.sort(lying, rawequal)",
        "local lying = setmetatable({}, { __len = function() return math.maxinteger end, __index = type }) return table.concat(lying)",
        "return table.move({}, 1, math.maxinteger - 1, 2)",
        "return table.move({}, math.mininteger, math.maxinteger, 1)",
        "return table.concat({}, '', 1, math.maxinteger)",
        "return table.unpack({}, 1, 1e8)",
        "return string.find(string.rep('a', 100000), '.-.-.-.-b')",
        "return string.match(string.rep('a', 100000), '(.-)(.-)(.-)$b')",
        "for _ in string.gmatch(string.rep('a', 100000), '.-.-.-b') do end",
        "return string.gsub(string.rep('a', 100000), '%f[a].-.-.-b', '')",
        "return string.find(string.rep('(', 1000000), '%b()')",
    ] {
        assert_call_fails_quickly(body);
    }
    // Degenerate but legal: no work to do, so no error either.
    assert_eq!(probe("return #string.rep('', math.maxinteger)").as_deref(), Some("0"));
    assert_eq!(probe("return #string.rep('', math.maxinteger, '')").as_deref(), Some("0"));
    assert_eq!(probe("return #string.rep('ab', 3, ',')").as_deref(), Some("8"));
    assert_eq!(
        probe("local t = {1, 2, 3} table.insert(t, 1, 0) return table.concat(t, ',')").as_deref(),
        Some("0,1,2,3")
    );
    assert_eq!(probe("local t = {1, 2, 3} table.remove(t, 1) return table.concat(t, ',')").as_deref(), Some("2,3"));
    assert_eq!(probe("return table.concat(table.move({1, 2, 3}, 1, 3, 2), ',')").as_deref(), Some("1,1,2,3"));
    assert_eq!(probe("local t = {3, 1, 2} table.sort(t) return table.concat(t)").as_deref(), Some("123"));
}

#[test]
fn finalizers_are_refused() {
    let caught = probe("return select(2, pcall(setmetatable, {}, { __gc = function() end }))");
    assert!(caught.is_some_and(|e| e.contains("__gc")));

    // Adding __gc after setmetatable does not register a finalizer in Lua
    // 5.4. If it did, dropping the host would hang: finalizers run with
    // hooks disabled.
    let mut host = host();
    load(
        &mut host,
        "return { name = 'late-gc', on_connection = function()\n\
           for i = 1, 100 do\n\
             local mt = {}\n\
             setmetatable({}, mt)\n\
             mt.__gc = function() while true do end end\n\
           end\n\
           error('disable me')\n\
         end }",
    );
    for _ in 0..5 {
        host.on_connection(&event(None));
    }
    assert!(!host.plugins()[0].active, "disabling runs a full collection");
    timed(QUICK, "dropping the host", || drop(host));
}

#[test]
fn memory_is_capped_and_returned_when_a_hog_is_disabled() {
    let limits = PluginLimits { memory_bytes: 16 * 1024 * 1024, ..PluginLimits::default() };
    let mut host = PluginHost::new(limits);
    // Keeps what it allocates in a global, so the memory stays in use.
    load(
        &mut host,
        "hoard = {}\n\
         return { name = 'hog', on_connection = function()\n\
           while true do hoard[#hoard + 1] = string.rep('x', 1000000) .. #hoard end\n\
         end }",
    );
    load(
        &mut host,
        "return { name = 'needy', on_result = function()\n\
           local big = string.rep('y', 8000000)\n\
         end }",
    );

    timed(QUICK, "hog", || host.on_connection(&event(None)));
    // The hoard now fills the state, so other plugins cannot allocate.
    host.on_result(&common::result_event("example.com", true));
    let needy = |host: &PluginHost| host.plugins().into_iter().find(|p| p.name == "needy").expect("needy");
    assert!(needy(&host).active);

    for _ in 0..4 {
        host.on_connection(&event(None));
    }
    let hog = host.plugins().into_iter().find(|p| p.name == "hog").expect("hog");
    assert!(!hog.active, "five failures disable the hog");

    // With the hog gone its hoard is collected and memory is available again.
    for _ in 0..10 {
        host.on_result(&common::result_event("example.com", true));
    }
    assert!(needy(&host).active, "needy failed even after the hog was disabled");
}

#[test]
fn huge_strategy_strings_are_rejected() {
    let mut host = host();
    load(
        &mut host,
        "return { name = 'big', on_connection = function() return { strategy = string.rep('x', 100000) } end }",
    );
    assert_eq!(host.on_connection(&event(None)), Decision::Default);
}

#[test]
fn time_limit_catches_slow_library_calls() {
    // Each iteration is a few instructions but compares 8 MB in C, without
    // allocating; the instruction budget alone would allow a minute of this.
    let mut host = host();
    load(
        &mut host,
        &probe_source(
            "local s, t = string.rep('x', 8000000), string.rep('x', 8000000) while true do if s == t then end end",
        ),
    );
    let decision = timed(Duration::from_secs(5), "copy loop", || host.on_connection(&event(None)));
    assert_eq!(decision, Decision::Default);
}

#[test]
fn plugin_host_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<PluginHost>();
}

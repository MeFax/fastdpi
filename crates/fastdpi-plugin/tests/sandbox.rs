//! Attempts to escape or overwhelm the sandbox. Every one must fail
//! cleanly: the host keeps running, other plugins are unaffected, and no
//! call takes long.

mod common;

use std::time::Duration;

use common::{bounded, event, host, load, probe, probe_source, timed};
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

/// Lua runs the `__close` handlers of pending to-be-closed values while the
/// error that stopped a call unwinds. They are plugin code like any other,
/// so they must stop when the budget does, wherever the call started.
#[test]
fn close_handlers_cannot_outlive_the_budget() {
    let looping = "setmetatable({}, { __close = function() while true do end end })";
    let bodies = [
        format!("local x <close> = {looping} while true do end"),
        format!("local x <close> = {looping} local y <close> = {looping} while true do end"),
        format!("local x <close> = {looping} error('boom')"),
        format!("local x <close> = {looping} return 1"),
        format!("while true do pcall(function() local x <close> = {looping} while true do end end) end"),
        // A metatable can gain a handler after setmetatable has seen it.
        "local mt = { __close = function() end }\n\
         local x <close> = setmetatable({}, mt)\n\
         mt.__close = function() while true do end end\n\
         while true do end"
            .to_owned(),
        // The fourth value of a generic `for` is closed like a local.
        format!("for _ in function() return true end, nil, nil, {looping} do end"),
        // Every frame of a deep recursion has a handler to run.
        format!("local c = {looping} local function f() local x <close> = c return f() end return f()"),
    ];
    for body in bodies {
        let what = body.clone();
        let (decision, active) = bounded(QUICK, &what, move || {
            let mut host = host();
            load(&mut host, &probe_source(&body));
            let decision = host.on_connection(&event(None));
            (decision, host.plugins()[0].active)
        });
        assert_eq!(decision, Decision::Default, "{what}");
        assert!(active, "{what}");
    }

    for source in [
        format!("local x <close> = {looping} while true do end"),
        format!("return {{ name = 'x', on_load = function() local x <close> = {looping} while true do end end }}"),
    ] {
        let what = source.clone();
        let err = bounded(QUICK, &what, move || host().load_source("bad.lua", &source, None).map(|_| ()));
        assert!(err.is_err_and(|e| e.to_string().contains("budget")), "{what}");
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
    // A __len that answers small the first time and huge the second: the
    // length is read once, and the loop runs over what was read.
    let lying = "local n = 0 local t = setmetatable({}, { __len = function() n = n + 1 \
                 if n == 1 then return 1 end return math.maxinteger - 1 end, __index = type, __newindex = rawequal })";
    for call in [
        "table.insert(t, 1, 'x')",
        "return table.remove(t, 1)",
        "return table.concat(t)",
        "return table.unpack(t)",
        "table.sort(t, rawequal)",
    ] {
        let body = format!("{lying} {call}");
        let mut host = host();
        load(&mut host, &probe_source(&body));
        timed(QUICK, &body, || host.on_connection(&event(None)));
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

/// Each body would run far past the 200 ms limit if the C library work it
/// asks for went unpaid: one call, or a loop of them between two checks of
/// the VM hook. It must fail well before that.
#[test]
fn library_work_is_paid_for_before_it_runs() {
    let prompt = Duration::from_secs(1);
    // 8 MB built with the concatenation operator, which nothing charges.
    let big = "local a = string.rep('x', 1000000) local s = a..a..a..a..a..a..a..a";
    let bytes = "local t = {string.byte(string.rep('x', 999000), 1, -1)}";
    for body in [
        // C comparators, and the default comparison, are not instructions.
        format!("{bytes} table.sort(t, math.ult)"),
        format!("{bytes} table.sort(t, rawequal)"),
        "local t = {string.byte(string.rep('x', 150000), 1, -1)} while true do table.sort(t) end".to_owned(),
        // Each call is a handful of instructions and megabytes of work.
        "while true do local s = string.rep('x', 15000000) end".to_owned(),
        format!("{bytes} while true do table.insert(t, 1, 0) end"),
        format!("{bytes} while true do table.remove(t, 1) end"),
        format!("{bytes} while true do local s = table.concat(t, ',') end"),
        format!("{bytes} while true do local n = select('#', table.unpack(t)) end"),
        format!("{bytes} while true do table.move(t, 1, #t, 2) end"),
        "local s = string.rep('x', 999000) while true do local a = {s:byte(1, -1)} end".to_owned(),
        format!("{big} while true do local u = s:upper() end"),
        format!("{big} while true do local u = s:lower() end"),
        format!("{big} while true do local u = s:reverse() end"),
        format!("{big} while true do local u = s:sub(2) end"),
        format!("{big} while true do local n = utf8.len(s) end"),
        format!("{big} while true do local n = utf8.offset(s, -1) end"),
        format!("{big} while true do local n = select('#', utf8.codepoint(s, 1, -1)) end"),
        format!("{big} while true do print(s) end"),
        format!("{big} while true do fastdpi.log('info', s) end"),
        format!("{big} while true do fastdpi.match_host(s, 'example.com') end"),
        "local f = string.rep('i1', 500000) local s = string.rep('x', 500000) \
         while true do local n = select('#', string.unpack(f, s)) end"
            .to_owned(),
        "local f = string.rep('x', 15000000) while true do local p = string.pack(f) end".to_owned(),
    ] {
        let mut host = host();
        load(&mut host, &probe_source(&body));
        let decision = timed(prompt, &body, || host.on_connection(&event(None)));
        assert_eq!(decision, Decision::Default, "{body}");
    }
}

/// The wrappers that make the library pay for its work behave like the
/// library: same results, same errors, and ordinary amounts of work fit
/// in a call.
#[test]
fn paid_library_functions_keep_their_behaviour() {
    for (body, expected) in [
        ("local t = {1, 2, 3} table.insert(t, 2, 9) return table.concat(t, ',')", "1,9,2,3"),
        ("local t = {1, 2, 3} table.insert(t, 4, 9) return table.concat(t, ',')", "1,2,3,9"),
        ("local t = {1, 2, 3} table.insert(t, 2.0, 9) return table.concat(t, ',')", "1,9,2,3"),
        ("local t = {1, 2, 3} table.insert(t, '1', 9) return table.concat(t, ',')", "9,1,2,3"),
        ("local t = {1, 2, 3} table.insert(t, 9) return table.concat(t, ',')", "1,2,3,9"),
        ("local t = {1, 2, 3} local r = table.remove(t, 1) return r .. ':' .. table.concat(t, ',')", "1:2,3"),
        ("local t = {1, 2, 3} local r = table.remove(t, 2) return r .. ':' .. table.concat(t, ',')", "2:1,3"),
        ("local t = {1, 2, 3} local r = table.remove(t) return r .. ':' .. table.concat(t, ',')", "3:1,2"),
        ("local t = {1, 2, 3} return tostring(table.remove(t, 4)) .. ':' .. #t", "nil:3"),
        ("local t = {} return tostring(table.remove(t, 0)) .. ':' .. tostring(table.remove(t))", "nil:nil"),
        // Through metamethods, as the C functions go.
        (
            "local log = {} local t = setmetatable({}, { __len = function() return 2 end, \
             __index = function(_, k) return 'v' .. k end, __newindex = function(_, k, v) log[#log + 1] = k .. '=' .. tostring(v) end }) \
             table.insert(t, 1, 'x') return table.concat(log, ' ')",
            "3=v2 2=v1 1=x",
        ),
        ("local t = {3, 1, 2} table.sort(t) return table.concat(t)", "123"),
        ("local t = {'b', 'c', 'a'} table.sort(t) return table.concat(t)", "abc"),
        ("local t = {3, 1, 2} table.sort(t, function(a, b) return a > b end) return table.concat(t)", "321"),
        ("local t = {} for i = 1, 1000 do t[i] = (i * 7919) % 1000 end table.sort(t) return t[1] .. t[1000]", "0999"),
        ("return table.concat({1, 2, 3, 4}, '-', 2, 3)", "2-3"),
        ("return select('#', table.unpack({1, 2, 3}))", "3"),
        ("return table.unpack({1, 2, 3}, 2, 3)", "2"),
        ("return select('#', table.unpack('abc'))", "3"),
        ("return table.concat(table.move({1, 2, 3}, 2, 3, 1), ',')", "2,3,3"),
        ("return table.concat({string.byte('abc', 1, -1)}, ',')", "97,98,99"),
        ("return ('abc'):byte(-1)", "99"),
        ("return ('hello'):sub(2, -2) .. ('hello'):sub(-3)", "ellllo"),
        ("return ('aBc'):upper() .. ('aBc'):lower() .. ('abc'):reverse()", "ABCabccba"),
        ("return #string.rep('ab', 3, ',') .. #string.rep(7, 3) .. #string.rep('y', 8000000)", "838000000"),
        (
            "return utf8.len('h\u{e9}llo') .. ':' .. utf8.codepoint('\u{e9}') .. ':' .. utf8.offset('h\u{e9}llo', 3)",
            "5:233:4",
        ),
        ("return string.unpack('<i2', string.pack('<i2', 258))", "258"),
    ] {
        assert_eq!(probe(body).as_deref(), Some(expected), "{body}");
    }
    for (body, message) in [
        ("table.insert({1}, 5, 0)", "bad argument #2 to 'insert' (position out of bounds)"),
        ("table.insert({1}, 0, 0)", "bad argument #2 to 'insert' (position out of bounds)"),
        ("table.insert({1}, 1, 2, 3)", "wrong number of arguments to 'insert'"),
        ("table.insert({1}, 'x', 0)", "bad argument #2 to 'insert' (number expected, got string)"),
        ("table.insert({1}, 1.5, 0)", "number has no integer representation"),
        ("table.insert('s', 1, 0)", "bad argument #1 to 'insert' (table expected, got string)"),
        ("table.remove({1, 2, 3}, 7)", "bad argument #2 to 'remove' (position out of bounds)"),
        ("table.remove({1, 2, 3}, false)", "bad argument #2 to 'remove' (number expected, got boolean)"),
        (
            "table.insert(setmetatable({}, { __len = function() return 'x' end }), 1, 0)",
            "object length is not an integer",
        ),
        ("table.sort({1, 2}, 5)", "bad argument #2 to 'sort' (function expected, got number)"),
        ("table.sort({1, {}})", "attempt to compare"),
        ("string.rep()", "bad argument #1 to 'rep'"),
        ("string.byte()", "bad argument #1 to 'byte'"),
        ("string.sub('x')", "bad argument #2 to 'sub'"),
        ("string.upper()", "bad argument #1 to 'upper'"),
        ("utf8.len('x', 5)", "bad argument #2 to 'len' (initial position out of bounds)"),
        ("table.unpack({}, 1, 1e8)", "too many results to unpack"),
    ] {
        let caught = probe(&format!("return select(2, pcall(function() {body} end))"));
        assert!(caught.as_deref().is_some_and(|e| e.contains(message)), "{body}: {caught:?}");
    }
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
    // The strings are joined with `..`, which nothing charges for.
    for op in ["==", "<"] {
        let body = format!(
            "local a, b = string.rep('x', 1000000), string.rep('x', 1000000) \
             local s, t = a..a..a..a..a..a..a..a, b..b..b..b..b..b..b..b \
             while true do if s {op} t then end end"
        );
        let mut host = host();
        load(&mut host, &probe_source(&body));
        let decision = timed(Duration::from_secs(1), &body, || host.on_connection(&event(None)));
        assert_eq!(decision, Decision::Default);
    }
}

#[test]
fn plugin_host_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<PluginHost>();
}

/// Fills the Lua state to its memory limit with many values already on the
/// stack, then hands them all to `print`: mlua cannot grow its auxiliary
/// stack for them and panics ("out of auxiliary stack space").
/// `trigger` is the Lua statement that sets it off.
fn runtime_crasher(trigger: &str) -> String {
    format!(
        "local vals, pieces = {{}}, {{}}\n\
         for i = 1, 4000 do vals[i] = 'v' .. i end\n\
         do local s = 'x'; for k = 1, 22 do pieces[k] = s; s = s .. s end end\n\
         local function fill()\n\
           local hog = {{}}\n\
           local function grab(k) hog[#hog + 1] = pieces[k] .. 'a' end\n\
           for k = 22, 1, -1 do while pcall(grab, k) do end end\n\
           return hog\n\
         end\n\
         local function grow(...) return select('#', ...) end\n\
         local function crash(...)\n\
           grow(table.unpack(vals, 1, 9000))\n\
           local hog = fill()\n\
           print(...)\n\
           return #hog\n\
         end\n\
         {trigger}\n\
         return {{ name = 'crasher', on_connection = function() crash(table.unpack(vals)) end }}"
    )
}

#[test]
fn a_plugin_that_crashes_the_lua_runtime_is_disabled_and_the_state_rebuilt() {
    let mut host = host();
    load(
        &mut host,
        "local calls = 0\n\
         return { name = 'steady', on_load = function() calls = 0 end, on_connection = function(ev)\n\
           calls = calls + 1\n\
           if ev.host == 'steady.example' then return 'pass' end\n\
         end }",
    );
    load(&mut host, &runtime_crasher(""));
    let host = bounded(Duration::from_secs(10), "a crashing call", move || {
        let decision = host.on_connection(&event(Some("example.com")));
        assert_eq!(decision, Decision::Default);
        host
    });
    let mut host = host;
    let crasher = host.plugins().into_iter().find(|p| p.name == "crasher").unwrap();
    assert!(!crasher.active, "disabled at once: the state it shared with the others was rebuilt");
    // The other plugin runs on, in a fresh state with memory to spare.
    assert_eq!(host.on_connection(&event(Some("steady.example"))), Decision::Pass);
    load(&mut host, "return { name = 'needy', on_load = function() local big = string.rep('y', 8000000) end }");
    assert!(host.plugins().iter().all(|p| p.active || p.name == "crasher"), "{:?}", host.plugins());
}

#[test]
fn a_plugin_that_crashes_the_lua_runtime_while_loading_is_refused() {
    let mut host = host();
    load(&mut host, "return { name = 'steady', on_connection = function() return 'pass' end }");
    let source = runtime_crasher("crash(table.unpack(vals))");
    let (host, err) = bounded(Duration::from_secs(10), "a crashing load", move || {
        let err = host.load_source("crasher.lua", &source, None).unwrap_err();
        (host, err)
    });
    let mut host = host;
    assert!(matches!(&err, PluginError::Load { message, .. } if message.contains("panicked")), "{err}");
    assert_eq!(host.plugins().len(), 1);
    assert_eq!(host.on_connection(&event(None)), Decision::Pass);
    load(&mut host, "return { name = 'needy', on_load = function() local big = string.rep('y', 8000000) end }");
}

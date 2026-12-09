use std::time::{Duration, Instant};

use super::*;

/// Serializes every result of a protected call, so both implementations
/// can be compared as strings. Error values are reduced to their message.
const PROBE: &str = r#"
return function(f, ...)
  local r = table.pack(pcall(f, ...))
  if not r[1] then
    local e = tostring(r[2]):gsub("^runtime error: ", ""):gsub("\n.*", ""):gsub("'string%.", "'")
    return "error: " .. e
  end
  local parts = {}
  for i = 2, r.n do parts[#parts + 1] = type(r[i]) .. ":" .. tostring(r[i]) end
  return table.concat(parts, "|")
end
"#;

struct Pair {
    stock: Lua,
    ported: Lua,
    _budget: Arc<Budget>,
}

impl Pair {
    fn new() -> Self {
        let budget = Arc::new(Budget::new());
        budget.arm(0);
        let ported = Lua::new();
        let string: Table = ported.globals().get("string").expect("string table");
        install(&ported, &string, &budget, 1 << 26).expect("install");
        Pair { stock: Lua::new(), ported, _budget: budget }
    }

    /// Evaluates `body` (a function of no arguments) in both states.
    fn run(&self, body: &str) -> (String, String) {
        let eval = |lua: &Lua| -> String {
            let probe: Function = lua.load(PROBE).eval().expect("probe");
            let f: Function =
                lua.load(format!("return function() {body} end")).set_name("=case").eval().expect("case compiles");
            let result: mlua::String = probe.call(f).expect("probe never fails");
            // Results may hold arbitrary bytes; escape them for comparison.
            result.as_bytes().escape_ascii().to_string()
        };
        (eval(&self.stock), eval(&self.ported))
    }
}

fn lua_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for b in s.bytes() {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03}")),
        }
    }
    out.push('"');
    out
}

const SUBJECTS: &[&str] = &[
    "",
    "hello world",
    "aaa",
    "  key = value  ",
    "THE (quick) [brown] fox",
    "a.b.c",
    "x=1, y=22, z=333",
    "\0a\0b",
    "f(a(b)c)d",
    "rr4---sn-4g5e6nzz.googlevideo.com",
    "tab\there\x0band\x0cthere",
    "\u{fc}n\u{ef}code \u{2603}",
    "abc123def456",
    "%%%",
];

const PATTERNS: &[&str] = &[
    "",
    "a",
    ".",
    "%a+",
    "%d+",
    "%w+",
    "(%w+)=(%w+)",
    "^%s*(.-)%s*$",
    "()",
    "()a()",
    "(a)(b)?",
    "%b()",
    "%b[]",
    "%f[%w]%w+",
    "%f[%W]",
    "[%a_][%w_]*",
    "[^%s]+",
    "a-",
    "a*",
    "a+",
    "a?b",
    ".-b",
    "(h)(e)(l)",
    "(.)%1",
    "$",
    "^$",
    "x*$",
    "%",
    "[a",
    "(",
    ")",
    "%1",
    "(()",
    "%g+",
    "%p",
    "%P+",
    "[%]]",
    "[]]",
    "[^]]",
    "[a-]",
    "[-a]",
    "[a-c]+",
    "[c-a]",
    "%z",
    "%Z+",
    "[%w-]+",
    "(%d)(%d)(%d)",
    "%bxy",
    "%f[%a]",
    "^(%a+)",
    "(%a+)$",
    "%.",
    "%%",
    "[%%]",
    "%s+",
    "%S+",
    "%c",
    "%l+",
    "%u+",
    "%x+",
    "[%l%d]+",
    "(([%a]+))",
    "%f",
    "%f[",
    "%b",
    "%bx",
    "%0",
    "%2",
    "((a)",
    "a)",
    "[^%d]-",
    "^",
    "^^",
    "$$",
    "a$b",
    "(.-)%.googlevideo%.com$",
    "^rr%d+%-%-%-",
    "%-+",
];

const INITS: &[&str] = &["", ", 1", ", 3", ", -2", ", -100", ", 100", ", 0", ", 2.0", ", '2'", ", 1.5", ", {}"];

fn assert_same(pair: &Pair, body: &str, mismatches: &mut Vec<String>) {
    let (stock, ported) = pair.run(body);
    if stock != ported {
        mismatches.push(format!("{body}\n  stock:  {stock}\n  ported: {ported}"));
    }
}

#[test]
fn matches_stock_lua_on_a_corpus() {
    let pair = Pair::new();
    let mut mismatches = Vec::new();
    let mut cases = 0;
    for subject in SUBJECTS {
        let s = lua_quote(subject);
        for pattern in PATTERNS {
            let p = lua_quote(pattern);
            for init in INITS {
                for body in
                    [format!("return string.find({s}, {p}{init})"), format!("return string.match({s}, {p}{init})")]
                {
                    assert_same(&pair, &body, &mut mismatches);
                    cases += 1;
                }
            }
            for body in [
                format!("return string.find({s}, {p}, 1, true)"),
                format!("return string.find({s}, {p}, -3, 1)"),
                format!(
                    "local t = {{}} for a, b in string.gmatch({s}, {p}) do t[#t + 1] = tostring(a) .. '/' .. tostring(b) end return table.concat(t, ';'), #t"
                ),
                format!(
                    "local t = {{}} for a in string.gmatch({s}, {p}, 3) do t[#t + 1] = tostring(a) end return table.concat(t, ';')"
                ),
                format!("return string.gsub({s}, {p}, '<%0>')"),
                format!("return string.gsub({s}, {p}, '[%1]')"),
                format!("return string.gsub({s}, {p}, '%%%2', 2)"),
                format!("return string.gsub({s}, {p}, 'x%')"),
                format!("return string.gsub({s}, {p}, 7)"),
                format!("return string.gsub({s}, {p}, 1.5)"),
                format!("return string.gsub({s}, {p}, {{ a = 'A', hello = false, [1] = 'one' }})"),
                format!("return string.gsub({s}, {p}, function(...) return select('#', ...) .. (...) end)"),
                format!("return string.gsub({s}, {p}, function() return nil end)"),
                format!("return string.gsub({s}, {p}, function() return {{}} end)"),
                format!("return string.gsub({s}, {p}, function() return true end)"),
                format!("return string.gsub({s}, {p}, true)"),
                format!("return string.gsub({s}, {p}, 'z', -1)"),
                format!("return string.gsub({s}, {p}, 'z', 0.5)"),
                format!("return string.gsub({s}, {p})"),
            ] {
                assert_same(&pair, &body, &mut mismatches);
                cases += 1;
            }
        }
    }
    for body in [
        "return string.find(123456, 34)",
        "return string.find('a', 1.5)",
        "return string.find(nil, 'a')",
        "return string.find('a')",
        "return string.match({}, 'a')",
        "return ('hello'):find('l')",
        "return ('k=v'):match('(%w)=(%w)')",
        "return string.gmatch('abc')",
        "local f = string.gmatch('a,b', '[^,]+') return f(), f(), f(), f()",
        "local f = string.gmatch('', '') return f(), f()",
        "return string.gsub('hello', '', '-')",
        "return string.gsub('abc', '%w', '%%1')",
        "return string.gsub('hello world', '(o)', '%1%1', 1)",
        "return string.gsub('hello', 'l+', function(m) return #m end)",
        "return string.gsub('abc', '()', '%1')",
        "return string.gsub('abc', '.', { a = 1, b = true })",
        "return string.find('a\\0b', '\\0')",
        "return string.find('a\\0b', '%z')",
        "return string.find('a\\0b', '[\\0]')",
        "return string.find('ab', '%b\\0')",
        "return string.rep('x', 3):find('x', -1)",
        "return string.find('aaa', 'a-', 4)",
        "return string.find('aaa', '', 4)",
        "return string.find('aaa', '', 5)",
        "return string.match(string.rep('(', 40) .. string.rep(')', 40), string.rep('%(', 33))",
        "return string.match(string.rep('a', 40), string.rep('(a)', 33))",
        "return string.match(string.rep('a', 40), string.rep('(a)', 32))",
    ] {
        assert_same(&pair, body, &mut mismatches);
        cases += 1;
    }
    assert!(cases > 10_000, "only {cases} cases");
    assert!(mismatches.is_empty(), "{} of {cases} cases differ:\n{}", mismatches.len(), mismatches.join("\n"));
}

#[test]
fn deep_recursion_reports_pattern_too_complex() {
    let pair = Pair::new();
    let body = format!("return string.match({}, {})", lua_quote(&"a".repeat(300)), lua_quote(&"a?".repeat(300)));
    let (stock, ported) = pair.run(&body);
    assert_eq!(stock, ported);
    assert!(ported.contains("pattern too complex"), "{ported}");
}

fn ported_with_budget(instructions: u32) -> (Lua, Arc<Budget>) {
    let budget = Arc::new(Budget::new());
    budget.arm(instructions);
    let lua = Lua::new();
    let string: Table = lua.globals().get("string").expect("string table");
    install(&lua, &string, &budget, 1 << 20).expect("install");
    (lua, budget)
}

#[test]
fn backtracking_bombs_run_out_of_budget_quickly() {
    for body in [
        "return string.find(string.rep('a', 100000), '.-.-.-.-b')",
        "return string.match(string.rep('a', 100000), '(.*)(.*)(.*)b')",
        "return string.gsub(string.rep('a', 100000), '.-.-.-b', '')",
        "for x in string.gmatch(string.rep('a', 100000), '.-.-.-b') do end",
        "return string.find(string.rep('(', 100000), '%b()')",
    ] {
        let (lua, budget) = ported_with_budget(200_000);
        let started = Instant::now();
        let err = lua.load(body).exec().expect_err(body);
        assert!(started.elapsed() < Duration::from_secs(2), "{body} took {:?}", started.elapsed());
        assert!(err.to_string().contains("instruction budget"), "{body}: {err}");
        assert!(budget.exhaustion().is_some());
    }
}

#[test]
fn honest_matching_fits_comfortably_in_the_default_budget() {
    let (lua, budget) = ported_with_budget(200_000);
    lua.load(
        r#"
        local host = "rr4---sn-4g5e6nzz.googlevideo.com"
        for i = 1, 200 do
          assert(host:find("googlevideo%.com$"))
          assert(host:match("^rr%d+%-%-%-") == "rr4---")
          local n = select(2, host:gsub("%-", "_"))
          assert(n == 4)
        end
        "#,
    )
    .exec()
    .expect("within budget");
    assert!(budget.exhaustion().is_none());
}

#[test]
fn gsub_output_is_capped_at_the_memory_limit() {
    let (lua, _budget) = ported_with_budget(0);
    let err = lua
        .load("return string.gsub(string.rep('a', 1000), 'a', string.rep('b', 10000))")
        .exec()
        .expect_err("10 MB result over a 1 MiB cap");
    assert!(err.to_string().contains("not enough memory"), "{err}");
}

#[test]
fn nested_gsub_results_share_the_cap() {
    // Each result alone fits in the 1 MiB cap; built at the same time, the
    // outer one half done while its callback runs the inner one, they do
    // not. Sixteen nested levels must not hold sixteen caps' worth.
    let (lua, _budget) = ported_with_budget(0);
    let outcome: String = lua
        .load(
            r#"
            local chunk = string.rep('x', 100000)
            local inner, err
            local outer = string.gsub(string.rep('a', 6) .. 'b', '.', function(c)
              if c == 'b' then
                inner, err = pcall(string.gsub, string.rep('a', 6), 'a', chunk)
                return ''
              end
              return chunk
            end)
            -- Everything reserved was given back: a result near the cap fits.
            local alone = string.gsub(string.rep('a', 10), 'a', chunk)
            err = inner and #err .. ' bytes' or tostring(err)
            return tostring(inner) .. ' ' .. err .. ' ' .. #outer .. ' ' .. #alone
            "#,
        )
        .eval()
        .expect("runs");
    assert!(outcome.starts_with("false "), "{outcome}");
    assert!(outcome.contains("not enough memory"), "{outcome}");
    assert!(outcome.ends_with(" 600000 1000000"), "{outcome}");
}

#[test]
fn errors_passed_on_from_gsub_callbacks_are_bounded() {
    let (lua, _budget) = ported_with_budget(0);
    let big = "y".repeat(1 << 20);
    lua.globals().set("big", big).expect("global");
    let err =
        lua.load("return string.gsub('a', 'a', function() error(big, 0) end)").exec().expect_err("the callback fails");
    let mlua::Error::CallbackError { cause, .. } = &err else { panic!("not from the callback: {err:?}") };
    let mlua::Error::RuntimeError(message) = cause.as_ref() else { panic!("not a runtime error: {cause:?}") };
    assert!(message.starts_with("yyyy") && message.len() < 8192, "{} bytes passed on", message.len());
}

#[test]
fn plain_find_is_linear() {
    let (lua, _budget) = ported_with_budget(0);
    let started = Instant::now();
    let found: Option<i64> = lua
        .load("return (string.find(string.rep('a', 4000000), string.rep('a', 2000000) .. 'b', 1, true))")
        .eval()
        .expect("runs");
    assert_eq!(found, None);
    assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
}

#[test]
fn nested_gsub_callbacks_are_bounded() {
    let (lua, _budget) = ported_with_budget(0);
    let err = lua
        .load("local function r(s) return (s:gsub('.', r)) end return r(string.rep('x', 50))")
        .exec()
        .expect_err("unbounded recursion through gsub");
    let message = err.to_string();
    assert!(message.contains("nested") || message.contains("stack overflow"), "{message}");
}

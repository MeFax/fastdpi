//! The Lua state shared by the plugins of one host, and the isolated global
//! environment each plugin gets inside it.

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mlua::{ChunkMode, Function, HookTriggers, Lua, LuaOptions, MultiValue, StdLib, Table, Value, VmState};

use crate::args::{bad_argument, describe, located, runtime, truncate, type_name};
use crate::budget::{Budget, HOOK_STEP, LogPermit};
use crate::hostname::{self, PatternKind};
use crate::{PluginLimits, pattern};

/// `tracing` target of everything plugins and the host log.
pub(crate) const LOG_TARGET: &str = "fastdpi::plugin";

const PRELUDE: &str = include_str!("prelude.lua");

/// Base functions copied into every environment as they are. `pcall`,
/// `xpcall`, `setmetatable` and `getmetatable` come from the prelude, and
/// `print` is routed to the log.
const SAFE_BASE: &[&str] = &[
    "assert", "error", "ipairs", "next", "pairs", "rawequal", "rawget", "rawlen", "rawset", "select", "tonumber",
    "tostring", "type", "_VERSION",
];

const LIBRARIES: &[&str] = &["string", "table", "math", "utf8"];

/// Longest log line a plugin can emit, in bytes.
const MAX_LOG_LEN: usize = 1024;

pub(crate) struct Sandbox {
    pub(crate) lua: Lua,
    pub(crate) budget: Arc<Budget>,
    /// Safe base functions, copied into every environment.
    base: Table,
    /// The hardened library tables. Every environment gets its own shallow
    /// copy, so a plugin that rewrites `string.find` only hurts itself.
    libraries: Vec<(&'static str, Table)>,
    match_host: Function,
    now_ms: Function,
}

impl Sandbox {
    pub(crate) fn new(limits: &PluginLimits) -> mlua::Result<Self> {
        let lua = Lua::new_with(StdLib::STRING | StdLib::TABLE | StdLib::MATH | StdLib::UTF8, LuaOptions::default())?;
        let budget = Arc::new(Budget::new());
        // The setup code below is trusted and runs unmetered.
        budget.arm(0);

        let step = match limits.instructions_per_call {
            0 => HOOK_STEP,
            n => n.min(HOOK_STEP),
        };
        let hook_budget = Arc::clone(&budget);
        lua.set_global_hook(HookTriggers::new().every_nth_instruction(step), move |_, _| {
            hook_budget.on_hook(step).map(|()| VmState::Continue)
        })?;

        let globals = lua.globals();
        let string: Table = globals.raw_get("string")?;
        pattern::install(&lua, &string, &budget, output_limit(limits.memory_bytes))?;

        let check_budget = Arc::clone(&budget);
        let check = lua.create_function(move |_, ()| check_budget.check())?;
        let charge_budget = Arc::clone(&budget);
        let charge = lua.create_function(move |_, units: f64| charge_budget.charge_lua(units))?;
        let normalize = lua.create_function(|lua, value: Value| {
            Ok(match value {
                Value::Error(err) => Value::String(lua.create_string(describe(&err))?),
                other => other,
            })
        })?;
        let safe: Table = lua.load(PRELUDE).set_name("=fastdpi-sandbox").set_mode(ChunkMode::Text).call((
            check,
            normalize,
            max_elements(limits.memory_bytes),
            charge,
        ))?;

        let base = lua.create_table()?;
        for name in SAFE_BASE {
            base.raw_set(*name, globals.raw_get::<Value>(*name)?)?;
        }
        for pair in safe.pairs::<Value, Value>() {
            let (name, function) = pair?;
            base.raw_set(name, function)?;
        }
        let libraries =
            LIBRARIES.iter().map(|&name| Ok((name, globals.raw_get::<Table>(name)?))).collect::<mlua::Result<_>>()?;
        let match_host = lua.create_function(|lua, args| match_host(args).map_err(|e| located(lua, e)))?;
        let now_ms = lua.create_function(|_, ()| Ok(now_ms()))?;

        budget.disarm();
        // Set last, so the setup above can never fail on it.
        if limits.memory_bytes > 0
            && let Err(err) = lua.set_memory_limit(limits.memory_bytes)
        {
            tracing::error!(target: LOG_TARGET, "cannot cap plugin memory: {err}");
        }
        Ok(Sandbox { lua, budget, base, libraries, match_host, now_ms })
    }

    /// A fresh global environment for one plugin.
    pub(crate) fn environment(&self, label: &Arc<Label>) -> mlua::Result<Table> {
        let lua = &self.lua;
        let env = lua.create_table()?;
        copy_into(&self.base, &env)?;
        for (name, library) in &self.libraries {
            let copy = lua.create_table()?;
            copy_into(library, &copy)?;
            env.raw_set(*name, copy)?;
        }

        let api = lua.create_table()?;
        api.raw_set("version", env!("CARGO_PKG_VERSION"))?;
        api.raw_set("log", log_function(lua, label, &self.budget)?)?;
        api.raw_set("match_host", self.match_host.clone())?;
        api.raw_set("now_ms", self.now_ms.clone())?;
        env.raw_set("fastdpi", api)?;
        env.raw_set("print", print_function(lua, label, &self.budget)?)?;
        env.raw_set("_G", env.clone())?;
        Ok(env)
    }
}

fn copy_into(from: &Table, to: &Table) -> mlua::Result<()> {
    for pair in from.pairs::<Value, Value>() {
        let (key, value) = pair?;
        to.raw_set(key, value)?;
    }
    Ok(())
}

/// Cap for the table-library loops that run without VM instructions. A real
/// table spends at least 16 bytes per element, so nothing that fits in the
/// memory limit is ever refused.
fn max_elements(memory_bytes: usize) -> i64 {
    let elements = if memory_bytes == 0 { 1 << 26 } else { (memory_bytes / 16).max(1024) };
    i64::try_from(elements).unwrap_or(i64::MAX)
}

/// Cap for strings the host builds on the Rust heap (`gsub` results), which
/// Lua's allocator does not see.
fn output_limit(memory_bytes: usize) -> usize {
    if memory_bytes == 0 { 1 << 30 } else { memory_bytes }
}

/// How a plugin is named in log lines: its origin until the plugin has
/// declared its name.
pub(crate) struct Label {
    origin: String,
    name: OnceLock<String>,
}

impl Label {
    pub(crate) fn new(origin: &str) -> Self {
        Label { origin: origin.to_owned(), name: OnceLock::new() }
    }

    pub(crate) fn set_name(&self, name: &str) {
        let _ = self.name.set(name.to_owned());
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name.get().unwrap_or(&self.origin))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// Unknown levels log at info rather than failing the plugin.
    fn parse(value: &Value) -> LogLevel {
        let Value::String(s) = value else { return LogLevel::Info };
        let level = s.as_bytes().to_ascii_lowercase();
        match level.as_slice() {
            b"error" | b"err" => LogLevel::Error,
            b"warn" | b"warning" => LogLevel::Warn,
            b"debug" => LogLevel::Debug,
            b"trace" => LogLevel::Trace,
            _ => LogLevel::Info,
        }
    }
}

/// `fastdpi.log(level, message)`; `fastdpi.log(message)` logs at info.
fn log_function(lua: &Lua, label: &Arc<Label>, budget: &Arc<Budget>) -> mlua::Result<Function> {
    let (label, budget) = (Arc::clone(label), Arc::clone(budget));
    lua.create_function(move |lua, args: MultiValue| {
        let (level, message) = match (args.front(), args.get(1)) {
            (None, _) => return Ok(()),
            (Some(message), None) => (LogLevel::Info, message),
            (Some(level), Some(message)) => (LogLevel::parse(level), message),
        };
        // A line that is dropped anyway is not worth converting.
        let permit = budget.log_line();
        if matches!(permit, LogPermit::Suppressed) {
            return Ok(());
        }
        let text = display(lua, &budget, message)?;
        emit(&label, permit, level, &text);
        Ok(())
    })
}

/// `print(...)`: tab-separated, to the log at info level. Standard output
/// goes nowhere in a service.
fn print_function(lua: &Lua, label: &Arc<Label>, budget: &Arc<Budget>) -> mlua::Result<Function> {
    let (label, budget) = (Arc::clone(label), Arc::clone(budget));
    lua.create_function(move |lua, args: MultiValue| {
        let permit = budget.log_line();
        if matches!(permit, LogPermit::Suppressed) {
            return Ok(());
        }
        let parts = args.iter().map(|value| display(lua, &budget, value)).collect::<mlua::Result<Vec<_>>>()?;
        emit(&label, permit, LogLevel::Info, &parts.join("\t"));
        Ok(())
    })
}

/// `tostring` semantics, including `__tostring`, which runs plugin code.
/// Only the start of a long string is read: the line is cut at
/// [`MAX_LOG_LEN`] bytes anyway, and converting megabytes on every call
/// would take time that no budget check sees.
fn display(lua: &Lua, budget: &Budget, value: &Value) -> mlua::Result<String> {
    Ok(match value {
        Value::String(s) => {
            let bytes = s.as_bytes();
            // A little past the cut, so a long string is still marked as cut.
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_LOG_LEN + 4)]).into_owned()
        }
        Value::Nil => "nil".to_owned(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(_) | Value::Number(_) => {
            lua.coerce_string(value.clone())?.map(|s| s.to_string_lossy()).unwrap_or_default()
        }
        other => {
            let _nested = budget.enter()?;
            match other.to_string() {
                Ok(text) => text,
                // A failing __tostring is the plugin's problem, unless it
                // failed because the budget ran out.
                Err(_) => {
                    budget.check()?;
                    format!("<{}>", type_name(other))
                }
            }
        }
    })
}

fn emit(label: &Label, permit: LogPermit, level: LogLevel, text: &str) {
    let text = sanitize(text);
    match level {
        LogLevel::Error => tracing::error!(target: LOG_TARGET, plugin = %label, "{text}"),
        LogLevel::Warn => tracing::warn!(target: LOG_TARGET, plugin = %label, "{text}"),
        LogLevel::Info => tracing::info!(target: LOG_TARGET, plugin = %label, "{text}"),
        LogLevel::Debug => tracing::debug!(target: LOG_TARGET, plugin = %label, "{text}"),
        LogLevel::Trace => tracing::trace!(target: LOG_TARGET, plugin = %label, "{text}"),
    }
    if matches!(permit, LogPermit::Last) {
        tracing::warn!(target: LOG_TARGET, plugin = %label, "further log lines from this call are suppressed");
    }
}

/// One bounded line: control characters are escaped so a plugin cannot
/// forge log lines.
fn sanitize(text: &str) -> String {
    let text = truncate(text, MAX_LOG_LEN);
    if !text.chars().any(|c| c.is_control() && c != '\t') {
        return text;
    }
    text.chars()
        .map(|c| if c.is_control() && c != '\t' { c.escape_default().to_string() } else { c.to_string() })
        .collect()
}

/// `fastdpi.match_host(host, pattern)` with host-list semantics. A nil host
/// (no SNI) matches nothing; an invalid pattern is an error, like a
/// malformed Lua pattern.
fn match_host((host, pattern): (Value, Value)) -> mlua::Result<bool> {
    let pattern = match &pattern {
        Value::String(s) => s.to_string_lossy(),
        other => return Err(bad_argument(2, "match_host", &format!("string expected, got {}", type_name(other)))),
    };
    let Some((kind, domain)) = hostname::parse_pattern(&pattern) else {
        return Err(runtime(format!("invalid host pattern '{}'", truncate(&pattern, 100))));
    };
    let host = match &host {
        Value::Nil => return Ok(false),
        Value::String(s) => s,
        other => return Err(bad_argument(1, "match_host", &format!("string expected, got {}", type_name(other)))),
    };
    // No name this long canonicalizes (four bytes per character at most,
    // and a trailing dot); refusing it here spares checking megabytes.
    if host.as_bytes().len() > 4 * hostname::MAX_NAME_LEN + 1 {
        return Ok(false);
    }
    let Ok(host) = host.to_str() else { return Ok(false) };
    let Some(name) = hostname::canonicalize(&host) else { return Ok(false) };
    Ok(host_matches(name.as_bytes(), kind, domain.as_bytes()))
}

/// Whether a canonical host matches one canonical pattern; the same rules
/// `HostList` applies through its suffix lookups.
fn host_matches(host: &[u8], kind: PatternKind, domain: &[u8]) -> bool {
    let subdomain =
        host.len() > domain.len() && host.ends_with(domain) && host.get(host.len() - domain.len() - 1) == Some(&b'.');
    match kind {
        PatternKind::Exact => host == domain,
        PatternKind::Domain => host == domain || subdomain,
        PatternKind::Subdomains => subdomain,
    }
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Settings from the profile, as Lua values. Arrays become sequences and
/// objects become tables; JSON null becomes nil.
pub(crate) fn json_to_lua(lua: &Lua, value: &serde_json::Value) -> mlua::Result<Value> {
    const MAX_DEPTH: usize = 64;
    fn convert(lua: &Lua, value: &serde_json::Value, depth: usize) -> mlua::Result<Value> {
        if depth > MAX_DEPTH {
            return Err(runtime("settings are nested too deeply"));
        }
        Ok(match value {
            serde_json::Value::Null => Value::Nil,
            serde_json::Value::Bool(b) => Value::Boolean(*b),
            serde_json::Value::Number(n) => match n.as_i64() {
                Some(i) => Value::Integer(i),
                None => Value::Number(n.as_f64().unwrap_or(f64::NAN)),
            },
            serde_json::Value::String(s) => Value::String(lua.create_string(s)?),
            serde_json::Value::Array(items) => {
                let table = lua.create_table_with_capacity(items.len(), 0)?;
                for (i, item) in items.iter().enumerate() {
                    table.raw_set(i + 1, convert(lua, item, depth + 1)?)?;
                }
                Value::Table(table)
            }
            serde_json::Value::Object(map) => {
                let table = lua.create_table_with_capacity(0, map.len())?;
                for (key, item) in map {
                    table.raw_set(key.as_str(), convert(lua, item, depth + 1)?)?;
                }
                Value::Table(table)
            }
        })
    }
    convert(lua, value, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(host: &str, pattern: &str) -> bool {
        let (kind, domain) = hostname::parse_pattern(pattern).expect("valid pattern");
        hostname::canonicalize(host).is_some_and(|name| host_matches(name.as_bytes(), kind, domain.as_bytes()))
    }

    #[test]
    fn host_matching_follows_hostlist_semantics() {
        let cases = [
            ("example.com", "example.com", true),
            ("www.example.com", "example.com", true),
            ("www.example.com", ".example.com", true),
            ("badexample.com", "example.com", false),
            ("example.com", "*.example.com", false),
            ("a.b.example.com", "*.example.com", true),
            ("example.com", "=example.com", true),
            ("www.example.com", "=example.com", false),
            ("WWW.Example.COM.", "example.com", true),
            ("shop.bücher.de", "xn--bcher-kva.de", true),
            ("xn--bcher-kva.de", "=BÜCHER.de", true),
            ("www..example.com", "example.com", false),
            ("example.com", "com", true),
        ];
        for (host, pattern, expected) in cases {
            assert_eq!(matches(host, pattern), expected, "{host} vs {pattern}");
        }
    }

    #[test]
    fn hostname_module_is_in_sync_with_hostlist() {
        // The two crates share this file without depending on each other.
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let theirs = manifest.join("../fastdpi-hostlist/src/hostname.rs");
        let Ok(theirs) = std::fs::read_to_string(&theirs) else {
            eprintln!("skipping: {} not found (crate built outside the workspace)", theirs.display());
            return;
        };
        let ours = std::fs::read_to_string(manifest.join("src/hostname.rs")).expect("own copy");
        assert!(
            theirs.replace("\r\n", "\n") == ours.replace("\r\n", "\n"),
            "src/hostname.rs differs from fastdpi-hostlist/src/hostname.rs; copy the changed file over"
        );
    }

    #[test]
    fn sanitize_escapes_control_characters() {
        assert_eq!(sanitize("a\tb"), "a\tb");
        assert_eq!(sanitize("line\nforged"), "line\\nforged");
        assert_eq!(sanitize(&"x".repeat(5000)).len(), MAX_LOG_LEN + 3);
    }

    #[test]
    fn json_settings_convert() {
        let lua = Lua::new();
        let value = serde_json::json!({"n": 3, "f": 1.5, "big": u64::MAX, "s": "x", "b": true, "list": [1, "two"], "nested": {"k": null}});
        let Value::Table(t) = json_to_lua(&lua, &value).expect("convert") else { panic!("not a table") };
        assert_eq!(t.get::<i64>("n").ok(), Some(3));
        assert_eq!(t.get::<f64>("f").ok(), Some(1.5));
        assert!(matches!(t.get::<Value>("big"), Ok(Value::Number(_))));
        assert_eq!(t.get::<String>("s").ok().as_deref(), Some("x"));
        assert_eq!(t.get::<bool>("b").ok(), Some(true));
        let list: Table = t.get("list").expect("list");
        assert_eq!(list.raw_len(), 2);
        assert_eq!(list.get::<String>(2).ok().as_deref(), Some("two"));

        let mut deep = serde_json::Value::Null;
        for _ in 0..100 {
            deep = serde_json::Value::Array(vec![deep]);
        }
        assert!(json_to_lua(&lua, &deep).is_err());
    }
}

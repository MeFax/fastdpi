//! The Lua state shared by the plugins of one host, and the isolated global
//! environment each plugin gets inside it.

use std::ffi::{c_int, c_void};
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mlua::{ChunkMode, Function, Lua, LuaOptions, MultiValue, StdLib, Table, Value, ffi};

use crate::args::{bad_argument, describe, located, lossy_head, runtime, truncate, truncate_lua, type_name};
use crate::budget::{Budget, HOOK_STEP, LogPermit};
use crate::{PluginLimits, pattern};
use fastdpi_hostlist::{HostPattern, MAX_HOST_INPUT_LEN};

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

/// How much of a value's text [`display`] reads: a little past the cut, so
/// a longer text is still marked as cut.
const LOG_READ_LEN: usize = MAX_LOG_LEN + 4;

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
    /// Lua's own `tostring`, for converting log arguments.
    tostring: Function,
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
        install_hook(&lua, &budget, step)?;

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
        let tostring = globals.raw_get::<Function>("tostring")?;

        budget.disarm();
        // Set last, so the setup above can never fail on it.
        if limits.memory_bytes > 0
            && let Err(err) = lua.set_memory_limit(limits.memory_bytes)
        {
            tracing::error!(target: LOG_TARGET, "cannot cap plugin memory: {err}");
        }
        Ok(Sandbox { lua, budget, base, libraries, match_host, now_ms, tostring })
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
        api.raw_set("log", log_function(lua, label, &self.budget, &self.tostring)?)?;
        api.raw_set("match_host", self.match_host.clone())?;
        api.raw_set("now_ms", self.now_ms.clone())?;
        env.raw_set("fastdpi", api)?;
        env.raw_set("print", print_function(lua, label, &self.budget, &self.tostring)?)?;
        env.raw_set("_G", env.clone())?;
        Ok(env)
    }
}

/// What the instruction hook needs, kept in a userdata in the registry so
/// it lives exactly as long as the Lua state.
struct HookData {
    budget: Arc<Budget>,
    step: u32,
}

/// Registry key of the [`HookData`] userdata (its address is the key).
static HOOK_DATA: u8 = 0;

/// Installs the hook that charges `step` instructions to `budget` every
/// `step` instructions and stops the call once it has run out.
///
/// This is not mlua's hook API. When an mlua hook returns an error, mlua
/// truncates the stack of the interrupted Lua function before raising it,
/// and Lua 5.4 runs the `__close` handlers of the to-be-closed values it
/// cuts off right there: inside the hook, where Lua calls no hooks, so a
/// looping handler would never be stopped. This hook only pushes its
/// message and raises it, so pending handlers run while the error unwinds,
/// with hooks enabled; the budget stays exhausted, so each of them is
/// stopped within `step` instructions too.
fn install_hook(lua: &Lua, budget: &Arc<Budget>, step: u32) -> mlua::Result<()> {
    let data = HookData { budget: Arc::clone(budget), step };
    let count = c_int::try_from(step).unwrap_or(c_int::MAX);
    // SAFETY: the closure runs as a protected C function on the state that
    // runs every plugin call. The userdata is sized and aligned for
    // `HookData` (Lua aligns userdata for any type), written once before
    // anything can read it, and dropped by its `__gc` exactly once. If an
    // allocation fails, Lua raises before `data` is written or before the
    // metatable is set, and the `HookData` is leaked rather than freed twice.
    unsafe {
        lua.exec_raw::<()>((), move |state| {
            let slot = ffi::lua_newuserdatauv(state, size_of::<HookData>(), 0).cast::<HookData>();
            slot.write(data);
            ffi::lua_createtable(state, 0, 1);
            ffi::lua_pushcfunction(state, drop_hook_data);
            ffi::lua_setfield(state, -2, c"__gc".as_ptr());
            ffi::lua_setmetatable(state, -2);
            ffi::lua_rawsetp(state, ffi::LUA_REGISTRYINDEX, hook_data_key());
            ffi::lua_sethook(state, Some(instruction_hook), ffi::LUA_MASKCOUNT, count);
        })
    }
}

fn hook_data_key() -> *const c_void {
    (&raw const HOOK_DATA).cast()
}

unsafe extern "C-unwind" fn instruction_hook(state: *mut ffi::lua_State, _: *mut ffi::lua_Debug) {
    // SAFETY: Lua calls this with room for LUA_MINSTACK more values. The
    // registry keeps the userdata alive and in place, so the pointer stays
    // valid after the pop. Nothing here needs dropping when `lua_error`
    // jumps out, and nothing is popped below the hook's own pushes, so no
    // to-be-closed value of the interrupted function is closed here.
    unsafe {
        ffi::lua_rawgetp(state, ffi::LUA_REGISTRYINDEX, hook_data_key());
        let data = ffi::lua_touserdata(state, -1).cast::<HookData>().cast_const();
        ffi::lua_pop(state, 1);
        let Some(data) = data.as_ref() else { return };
        if data.budget.on_hook(data.step).is_err() {
            let message = data.budget.message();
            ffi::lua_pushlstring(state, message.as_ptr().cast(), message.len());
            ffi::lua_error(state);
        }
    }
}

unsafe extern "C-unwind" fn drop_hook_data(state: *mut ffi::lua_State) -> c_int {
    // SAFETY: only the `HookData` userdata has this metatable, which plugins
    // cannot reach, and Lua runs its `__gc` once.
    unsafe {
        let data = ffi::lua_touserdata(state, 1).cast::<HookData>();
        if !data.is_null() {
            data.drop_in_place();
        }
    }
    0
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
fn log_function(lua: &Lua, label: &Arc<Label>, budget: &Arc<Budget>, tostring: &Function) -> mlua::Result<Function> {
    let (label, budget, tostring) = (Arc::clone(label), Arc::clone(budget), tostring.clone());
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
        let text = display(lua, &budget, &tostring, message)?;
        emit(&label, permit, level, &text);
        Ok(())
    })
}

/// `print(...)`: tab-separated, to the log at info level. Standard output
/// goes nowhere in a service.
fn print_function(lua: &Lua, label: &Arc<Label>, budget: &Arc<Budget>, tostring: &Function) -> mlua::Result<Function> {
    let (label, budget, tostring) = (Arc::clone(label), Arc::clone(budget), tostring.clone());
    lua.create_function(move |lua, args: MultiValue| {
        let permit = budget.log_line();
        if matches!(permit, LogPermit::Suppressed) {
            return Ok(());
        }
        let line = print_line(&args, |value| display(lua, &budget, &tostring, value))?;
        emit(&label, permit, LogLevel::Info, &line);
        Ok(())
    })
}

/// The tab-separated text of `print`'s arguments, as far as the log line
/// goes: arguments past the cut are not converted (nor their `__tostring`
/// run), so the line stays a few kilobytes however many there are.
fn print_line(args: &MultiValue, mut display: impl FnMut(&Value) -> mlua::Result<String>) -> mlua::Result<String> {
    let mut line = String::new();
    for (i, value) in args.iter().enumerate() {
        if line.len() > MAX_LOG_LEN {
            break;
        }
        if i > 0 {
            line.push('\t');
        }
        line.push_str(&display(value)?);
    }
    Ok(line)
}

/// `tostring` semantics, including `__tostring`, which runs plugin code.
/// Only the start of the text is read ([`LOG_READ_LEN`] bytes): the line is
/// cut at [`MAX_LOG_LEN`] bytes anyway, and the text can be as large as the
/// memory limit. Converting it all would copy that much to the Rust heap,
/// where the limit does not see it, once per argument and call.
fn display(lua: &Lua, budget: &Budget, tostring: &Function, value: &Value) -> mlua::Result<String> {
    Ok(match value {
        Value::String(s) => lossy_head(s, LOG_READ_LEN),
        Value::Nil => "nil".to_owned(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(_) | Value::Number(_) => {
            lua.coerce_string(value.clone())?.map(|s| s.to_string_lossy()).unwrap_or_default()
        }
        other => {
            let _nested = budget.enter()?;
            // Lua's tostring leaves the text in a Lua string, inside the
            // memory limit, and only its start is copied out. It raises an
            // error unless __tostring returns a string.
            match tostring.call::<Value>(other.clone()) {
                Ok(Value::String(text)) => lossy_head(&text, LOG_READ_LEN),
                // A failing __tostring is the plugin's problem, unless it
                // failed because the budget ran out.
                _ => {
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
    let text = match &pattern {
        Value::String(s) => s,
        other => return Err(bad_argument(2, "match_host", &format!("string expected, got {}", type_name(other)))),
    };
    let invalid = || runtime(format!("invalid host pattern '{}'", truncate_lua(text, 100)));
    // Read in place: the pattern can be as large as the memory limit. Only
    // its trimmed text counts, and no pattern parses that is longer than a
    // host plus a `*.` prefix, so a longer one is refused without a copy.
    // (Invalid UTF-8 never parses either.)
    let Ok(borrowed) = text.to_str() else { return Err(invalid()) };
    let trimmed = borrowed.trim();
    if trimmed.len() > MAX_HOST_INPUT_LEN + 2 {
        return Err(invalid());
    }
    let Ok(pattern) = HostPattern::parse(trimmed) else { return Err(invalid()) };
    let host = match &host {
        Value::Nil => return Ok(false),
        Value::String(s) => s,
        other => return Err(bad_argument(1, "match_host", &format!("string expected, got {}", type_name(other)))),
    };
    // No name this long canonicalizes; refusing it here spares checking
    // megabytes.
    if host.as_bytes().len() > MAX_HOST_INPUT_LEN {
        return Ok(false);
    }
    let Ok(host) = host.to_str() else { return Ok(false) };
    Ok(pattern.matches(&host))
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

    #[test]
    fn sanitize_escapes_control_characters() {
        assert_eq!(sanitize("a\tb"), "a\tb");
        assert_eq!(sanitize("line\nforged"), "line\\nforged");
        assert_eq!(sanitize(&"x".repeat(5000)).len(), MAX_LOG_LEN + 3);
    }

    /// A sandbox-free setup for [`display`]: plain Lua, unlimited budget.
    fn display_setup() -> (Lua, Budget, Function) {
        let lua = Lua::new();
        let budget = Budget::new();
        budget.arm(0);
        let tostring = lua.globals().get("tostring").expect("tostring");
        (lua, budget, tostring)
    }

    #[test]
    fn huge_tostring_results_are_read_only_as_far_as_the_line_goes() {
        let (lua, budget, tostring) = display_setup();
        let values: MultiValue = lua
            .load(
                "local big = string.rep('x', 1 << 20)
                 return big,
                   setmetatable({}, { __tostring = function() return big end }),
                   setmetatable({}, { __name = big })",
            )
            .eval()
            .expect("values");
        for value in values.iter() {
            let text = display(&lua, &budget, &tostring, value).expect("display");
            assert_eq!(text.len(), LOG_READ_LEN, "{}", type_name(value));
        }

        // A full line ends the conversion: the other arguments, and their
        // __tostring, are never touched.
        let many = MultiValue::from_vec(vec![values[1].clone(); 1000]);
        let mut converted = 0;
        let line = print_line(&many, |value| {
            converted += 1;
            display(&lua, &budget, &tostring, value)
        })
        .expect("line");
        assert_eq!((converted, line.len()), (1, LOG_READ_LEN));
        assert_eq!(sanitize(&line), format!("{}...", "x".repeat(MAX_LOG_LEN)));
    }

    #[test]
    fn ordinary_values_print_as_before() {
        let (lua, budget, tostring) = display_setup();
        let values: MultiValue = lua
            .load(
                "return 'a', 1, 2.5, nil, true,
                   setmetatable({}, { __tostring = function() return 'custom' end }),
                   setmetatable({}, { __tostring = function() return 1 end }),
                   setmetatable({}, { __tostring = function() return {} end }),
                   setmetatable({}, { __tostring = function() error('boom') end })",
            )
            .eval()
            .expect("values");
        let line = print_line(&values, |value| display(&lua, &budget, &tostring, value)).expect("line");
        assert_eq!(line, "a\t1\t2.5\tnil\ttrue\tcustom\t1\t<table>\t<table>");

        // Short arguments keep going until the line is full.
        let many = MultiValue::from_vec(vec![Value::Integer(7); 1000]);
        let line = print_line(&many, |value| display(&lua, &budget, &tostring, value)).expect("line");
        assert_eq!(line.len(), MAX_LOG_LEN + 1);
        assert!(line.starts_with("7\t7\t7"));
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

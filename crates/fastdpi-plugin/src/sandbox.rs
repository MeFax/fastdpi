//! The sandboxed Lua state shared by all plugins of one [`PluginHost`].
//!
//! * Only `string`, `table`, `math`, `utf8` and the base library are opened;
//!   the dangerous base functions are removed from the real globals.
//! * Every plugin chunk runs with its **own** `_ENV`: a fresh table holding
//!   the whitelisted base functions, private shallow copies of the library
//!   tables and a private `fastdpi` API table. Plugins therefore cannot see or
//!   tamper with each other's globals or with the shared library tables.
//! * The string metatable is locked (`getmetatable("")` returns `false`) so
//!   the string methods every plugin shares cannot be replaced.
//! * `setmetatable` refuses `__gc` metamethods so no plugin code can run
//!   outside of a budgeted hook call.
//! * Chunks are loaded in text mode only (no precompiled bytecode).
//! * An instruction-count hook enforces the per-call budget and the state has
//!   a memory limit.
//!
//! [`PluginHost`]: crate::PluginHost

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mlua::{
    ChunkMode, Function, HookTriggers, IntoLuaMulti, Lua, LuaOptions, StdLib, Table, Value,
    Variadic, VmState,
};

use crate::{PluginLimits, hostmatch};

/// `tracing` target used for everything plugins log.
pub(crate) const LOG_TARGET: &str = "fastdpi::plugin";

/// Error message raised inside Lua when the instruction budget is exhausted.
const BUDGET_MESSAGE: &str = "instruction budget exceeded";

/// Longest message (in bytes) a single `fastdpi.log` call may emit.
const MAX_LOG_MESSAGE: usize = 4096;

/// Base library functions that stay available to plugins.
const SAFE_BASE: &[&str] = &[
    "assert",
    "error",
    "getmetatable",
    "ipairs",
    "next",
    "pairs",
    "pcall",
    "rawequal",
    "rawget",
    "rawlen",
    "rawset",
    "select",
    "tonumber",
    "tostring",
    "type",
    "xpcall",
    "_VERSION",
];

/// Globals removed from the real global table (defence in depth: plugins
/// never see the real globals, but nothing dangerous should live there).
const REMOVED_GLOBALS: &[&str] = &[
    "collectgarbage",
    "dofile",
    "load",
    "loadfile",
    "loadstring",
    "require",
    "module",
    "print",
    "warn",
    "io",
    "os",
    "package",
    "debug",
    "coroutine",
];

/// Library tables each plugin receives a private copy of.
const LIBRARIES: &[&str] = &["string", "table", "math", "utf8"];

/// Runs once in the real global environment while the state is built.
/// Locks the string metatable and returns the `__gc`-refusing
/// `setmetatable` replacement.
const PRELUDE: &str = r#"
local string_mt = getmetatable("")
if string_mt then string_mt.__metatable = false end
local raw_setmetatable, rawget, type, error = setmetatable, rawget, type, error
return function(t, mt)
  if type(mt) == "table" and rawget(mt, "__gc") ~= nil then
    error("__gc metamethods are not available to plugins", 2)
  end
  return raw_setmetatable(t, mt)
end
"#;

/// State shared between the host and the Rust callbacks living in Lua.
pub(crate) struct CallCtx {
    /// Approximate number of VM instructions executed by the current call.
    used: AtomicU64,
    /// Instruction budget per call (0 = unlimited).
    limit: u64,
    /// Instructions between two budget checks.
    step: u32,
    /// Set once the current call exhausted its budget; the hook then fails
    /// on every instruction until the next call re-arms it.
    tripped: AtomicBool,
    /// Name of the plugin currently executing (used for log records).
    current: Mutex<Arc<str>>,
}

impl CallCtx {
    fn new(limit: u32) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit: u64::from(limit),
            // Check roughly 32 times per budget, but at least every 4096
            // instructions, so overshoot stays small and overhead negligible.
            step: (limit / 32).clamp(1, 4096),
            tripped: AtomicBool::new(false),
            current: Mutex::new(Arc::from("")),
        }
    }

    /// True when the last call ran out of instructions.
    pub(crate) fn budget_exhausted(&self) -> bool {
        self.tripped.load(Ordering::Relaxed)
    }

    fn current(&self) -> Arc<str> {
        Arc::clone(&self.current.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Rust functions exposed to plugins (shared by every plugin's API table).
struct Api {
    log: Function,
    print: Function,
    match_host: Function,
    now_ms: Function,
}

/// A configured Lua state plus everything needed to build plugin sandboxes.
pub(crate) struct Sandbox {
    ctx: Arc<CallCtx>,
    /// Whitelisted base functions copied into every plugin environment.
    base: Vec<(&'static str, Value)>,
    /// Original library tables, shallow-copied into every environment.
    libs: Vec<(&'static str, Table)>,
    api: Api,
    /// Declared last so every Lua handle above is released first.
    pub(crate) lua: Lua,
}

impl Sandbox {
    /// Builds a sandboxed state honouring `limits`.
    pub(crate) fn new(limits: &PluginLimits) -> mlua::Result<Self> {
        let lua = Lua::new_with(
            StdLib::STRING | StdLib::TABLE | StdLib::MATH | StdLib::UTF8,
            LuaOptions::new(),
        )?;
        let ctx = Arc::new(CallCtx::new(limits.instructions_per_call));

        let safe_setmetatable: Function = lua
            .load(PRELUDE)
            .set_name("=fastdpi-sandbox")
            .set_mode(ChunkMode::Text)
            .eval()?;

        let globals = lua.globals();
        let mut base = Vec::with_capacity(SAFE_BASE.len() + 2);
        for &name in SAFE_BASE {
            let value: Value = globals.raw_get(name)?;
            if !value.is_nil() {
                base.push((name, value));
            }
        }
        base.push(("setmetatable", Value::Function(safe_setmetatable)));

        let mut libs = Vec::with_capacity(LIBRARIES.len());
        for &name in LIBRARIES {
            if let Value::Table(lib) = globals.raw_get::<Value>(name)? {
                libs.push((name, lib));
            }
        }
        // `string.dump` is useless without `load` but reachable through the
        // shared string metatable, so drop it from the original table too.
        if let Some((_, string)) = libs.iter().find(|(name, _)| *name == "string") {
            string.raw_set("dump", Value::Nil)?;
        }
        for &name in REMOVED_GLOBALS {
            globals.raw_set(name, Value::Nil)?;
        }

        let api = Api {
            log: create_log(&lua, Arc::clone(&ctx))?,
            print: create_print(&lua, Arc::clone(&ctx))?,
            match_host: create_match_host(&lua)?,
            now_ms: lua.create_function(|_, ()| Ok(now_ms()))?,
        };
        base.push(("print", Value::Function(api.print.clone())));

        if ctx.limit > 0 {
            arm_budget_hook(&lua, &ctx)?;
        }

        Ok(Self {
            ctx,
            base,
            libs,
            api,
            lua,
        })
    }

    /// Caps the memory of the whole state (`0` = unlimited). Called once the
    /// host finished its own setup, so a tiny limit makes plugin loading fail
    /// instead of host construction.
    pub(crate) fn apply_memory_limit(&self, bytes: usize) {
        if bytes > 0
            && let Err(err) = self.lua.set_memory_limit(bytes)
        {
            tracing::warn!(target: LOG_TARGET, error = %err, "cannot apply the plugin memory limit");
        }
    }

    /// Resets the instruction budget (re-arming the hook if the previous call
    /// tripped it) and records which plugin is about to run.
    fn begin(&self, label: &Arc<str>) {
        let ctx = &self.ctx;
        ctx.used.store(0, Ordering::Relaxed);
        if ctx.tripped.swap(false, Ordering::Relaxed)
            && let Err(err) = arm_budget_hook(&self.lua, ctx)
        {
            // Leave the always-failing hook in place: every call then fails
            // fast, which is safe.
            ctx.tripped.store(true, Ordering::Relaxed);
            tracing::error!(target: LOG_TARGET, error = %err, "cannot re-arm the plugin instruction budget");
        }
        let mut current = ctx.current.lock().unwrap_or_else(PoisonError::into_inner);
        if !Arc::ptr_eq(&current, label) {
            *current = Arc::clone(label);
        }
    }

    /// Creates a fresh `_ENV` table for one plugin.
    pub(crate) fn new_env(&self) -> mlua::Result<Table> {
        let lua = &self.lua;
        let env = lua.create_table_with_capacity(0, self.base.len() + self.libs.len() + 2)?;
        for (name, value) in &self.base {
            env.raw_set(*name, value)?;
        }
        for (name, lib) in &self.libs {
            let copy = lua.create_table_with_capacity(0, lib.raw_len().max(32))?;
            for pair in lib.pairs::<Value, Value>() {
                let (key, value) = pair?;
                copy.raw_set(key, value)?;
            }
            env.raw_set(*name, copy)?;
        }

        let api = lua.create_table_with_capacity(0, 6)?;
        api.raw_set("version", env!("CARGO_PKG_VERSION"))?;
        api.raw_set("log", &self.api.log)?;
        api.raw_set("match_host", &self.api.match_host)?;
        api.raw_set("now_ms", &self.api.now_ms)?;
        api.raw_set("null", Value::NULL)?;
        env.raw_set("fastdpi", api)?;
        env.raw_set("_G", &env)?;
        Ok(env)
    }

    /// Evaluates a plugin chunk in its own environment and returns the
    /// chunk's first return value.
    pub(crate) fn eval_chunk(
        &self,
        chunk_name: &str,
        label: &Arc<str>,
        source: &str,
    ) -> Result<Value, String> {
        let env = self.new_env().map_err(|err| summarize_error(&err))?;
        self.begin(label);
        self.lua
            .load(source)
            .set_name(chunk_name)
            .set_mode(ChunkMode::Text)
            .set_environment(env)
            .eval::<Value>()
            .map_err(|err| self.describe(&err))
    }

    /// Calls a plugin function with a fresh instruction budget.
    pub(crate) fn call(
        &self,
        label: &Arc<str>,
        func: &Function,
        args: impl IntoLuaMulti,
    ) -> Result<Value, String> {
        self.begin(label);
        func.call::<Value>(args).map_err(|err| self.describe(&err))
    }

    /// Human readable, single-paragraph description of a failed call.
    pub(crate) fn describe(&self, err: &mlua::Error) -> String {
        if self.ctx.budget_exhausted() {
            format!(
                "{BUDGET_MESSAGE} (limit: {} instructions per call)",
                self.ctx.limit
            )
        } else {
            summarize_error(err)
        }
    }
}

/// Installs the instruction-count hook that enforces the per-call budget.
///
/// The hook runs every `ctx.step` instructions. Once the budget is used up it
/// raises an error **and** switches itself to an always-failing hook that runs
/// on every instruction: a fixed check interval alone could be dodged by a
/// `pcall` loop whose period lines up with the interval (the error would
/// always fire inside the protected call), whereas failing on every
/// instruction also fails the code around each `pcall`, unwinding the whole
/// stack quickly. [`Sandbox::begin`] re-arms the regular hook for the next
/// call.
///
/// Global hooks keep their callback in Rust memory, so (re)installing one
/// from inside a hook never allocates Lua memory and cannot hit the memory
/// limit.
fn arm_budget_hook(lua: &Lua, ctx: &Arc<CallCtx>) -> mlua::Result<()> {
    let step = u64::from(ctx.step);
    let ctx_hook = Arc::clone(ctx);
    lua.set_global_hook(
        HookTriggers::new().every_nth_instruction(ctx.step),
        move |lua, _| {
            let used = ctx_hook
                .used
                .fetch_add(step, Ordering::Relaxed)
                .saturating_add(step);
            if used <= ctx_hook.limit {
                return Ok(VmState::Continue);
            }
            if !ctx_hook.tripped.swap(true, Ordering::Relaxed) {
                // If this fails the regular hook stays and keeps raising the
                // error every `step` instructions, which is still bounded by the
                // nesting depth of protected calls.
                let _ = lua
                    .set_global_hook(HookTriggers::new().every_nth_instruction(1), |_, _| {
                        Err(mlua::Error::runtime(BUDGET_MESSAGE))
                    });
            }
            Err(mlua::Error::runtime(BUDGET_MESSAGE))
        },
    )
}

/// Reduces an mlua error to its message, without Rust/Lua tracebacks.
pub(crate) fn summarize_error(err: &mlua::Error) -> String {
    use mlua::Error as E;
    let mut message = match err {
        E::CallbackError { cause, .. } => return summarize_error(cause),
        E::WithContext { context, cause } => format!("{context}: {}", summarize_error(cause)),
        E::SyntaxError { message, .. } => message.clone(),
        E::RuntimeError(message) => message.clone(),
        E::MemoryError(_) => "out of memory (plugin memory limit reached)".to_owned(),
        other => other.to_string(),
    };
    if let Some(pos) = message.find("\nstack traceback:") {
        message.truncate(pos);
    }
    let trimmed_len = message.trim_end().len();
    message.truncate(trimmed_len);
    message
}

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[derive(Debug, Clone, Copy)]
enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn parse(value: &Value) -> Option<Self> {
        let Value::String(s) = value else { return None };
        let bytes = s.as_bytes();
        let bytes: &[u8] = &bytes;
        let level = match bytes.trim_ascii() {
            b if b.eq_ignore_ascii_case(b"trace") => Self::Trace,
            b if b.eq_ignore_ascii_case(b"debug") => Self::Debug,
            b if b.eq_ignore_ascii_case(b"info") => Self::Info,
            b if b.eq_ignore_ascii_case(b"warn") || b.eq_ignore_ascii_case(b"warning") => {
                Self::Warn
            }
            b if b.eq_ignore_ascii_case(b"error") => Self::Error,
            _ => return None,
        };
        Some(level)
    }
}

/// Appends a printable form of `value` to `out` **without** calling any Lua
/// metamethod (so logging can never re-enter plugin code).
fn append_value(out: &mut String, value: &Value) {
    match value {
        Value::Nil => out.push_str("nil"),
        Value::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Integer(i) => {
            let _ = write!(out, "{i}");
        }
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => out.push_str(&s.to_string_lossy()),
        Value::LightUserData(ud) if ud.0.is_null() => out.push_str("null"),
        other => {
            let _ = write!(out, "{}: {:p}", other.type_name(), other.to_pointer());
        }
    }
}

/// Truncates `s` to at most `max` bytes on a char boundary.
pub(crate) fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
}

fn emit(level: Level, plugin: &str, message: &str) {
    match level {
        Level::Trace => tracing::trace!(target: LOG_TARGET, plugin, "{message}"),
        Level::Debug => tracing::debug!(target: LOG_TARGET, plugin, "{message}"),
        Level::Info => tracing::info!(target: LOG_TARGET, plugin, "{message}"),
        Level::Warn => tracing::warn!(target: LOG_TARGET, plugin, "{message}"),
        Level::Error => tracing::error!(target: LOG_TARGET, plugin, "{message}"),
    }
}

/// `fastdpi.log(level, msg)`. A single argument is logged at `info`.
fn create_log(lua: &Lua, ctx: Arc<CallCtx>) -> mlua::Result<Function> {
    lua.create_function(move |_, (first, second): (Value, Value)| {
        let (level, message) = match Level::parse(&first) {
            Some(level) => (level, &second),
            None if second.is_nil() => (Level::Info, &first),
            // Unknown level name: still log, at info, keeping the message.
            None => (Level::Info, &second),
        };
        let mut text = String::new();
        append_value(&mut text, message);
        truncate_utf8(&mut text, MAX_LOG_MESSAGE);
        emit(level, &ctx.current(), &text);
        Ok(())
    })
}

/// `print(...)`: tab-separated values logged at `info`.
fn create_print(lua: &Lua, ctx: Arc<CallCtx>) -> mlua::Result<Function> {
    lua.create_function(move |_, args: Variadic<Value>| {
        let mut text = String::new();
        for (i, value) in args.iter().enumerate() {
            if i > 0 {
                text.push('\t');
            }
            append_value(&mut text, value);
            if text.len() > MAX_LOG_MESSAGE {
                break;
            }
        }
        truncate_utf8(&mut text, MAX_LOG_MESSAGE);
        emit(Level::Info, &ctx.current(), &text);
        Ok(())
    })
}

/// `fastdpi.match_host(host, pattern | {patterns...}) -> boolean`.
///
/// A `nil` host never matches (so `ev.host` can be passed directly).
fn create_match_host(lua: &Lua) -> mlua::Result<Function> {
    lua.create_function(|_, (host, pattern): (Value, Value)| {
        let host = match &host {
            Value::Nil => return Ok(false),
            Value::String(s) => s.clone(),
            other => {
                return Err(mlua::Error::runtime(format!(
                    "bad argument #1 to 'match_host' (string expected, got {})",
                    other.type_name()
                )));
            }
        };
        let Ok(host) = host.to_str() else {
            return Ok(false);
        };
        match &pattern {
            Value::String(p) => Ok(p.to_str().is_ok_and(|p| hostmatch::match_host(&host, &p))),
            Value::Table(list) => {
                for i in 1..=list.raw_len() {
                    if let Value::String(p) = list.raw_get::<Value>(i)? {
                        if p.to_str().is_ok_and(|p| hostmatch::match_host(&host, &p)) {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            other => Err(mlua::Error::runtime(format!(
                "bad argument #2 to 'match_host' (string or table expected, got {})",
                other.type_name()
            ))),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> Sandbox {
        Sandbox::new(&PluginLimits::default()).expect("sandbox")
    }

    fn eval(sb: &Sandbox, src: &str) -> Result<Value, String> {
        sb.eval_chunk("@test", &Arc::from("test"), src)
    }

    #[test]
    fn dangerous_globals_are_absent() {
        let sb = sandbox();
        let v = eval(
            &sb,
            r#"
            return os == nil and io == nil and require == nil and load == nil
               and loadfile == nil and dofile == nil and debug == nil
               and package == nil and collectgarbage == nil and coroutine == nil
               and string.dump == nil and loadstring == nil and warn == nil
            "#,
        )
        .expect("eval");
        assert_eq!(v, Value::Boolean(true));
        // The real globals are clean too.
        for name in REMOVED_GLOBALS {
            assert!(
                sb.lua
                    .globals()
                    .raw_get::<Value>(*name)
                    .expect("get")
                    .is_nil(),
                "{name}"
            );
        }
    }

    #[test]
    fn string_metatable_is_locked() {
        let sb = sandbox();
        let v = eval(&sb, r#"return getmetatable("")"#).expect("eval");
        assert_eq!(v, Value::Boolean(false));
        // String methods still work.
        let v = eval(&sb, r#"return ("abc"):upper()"#).expect("eval");
        assert_eq!(
            v.as_string().map(|s| s.to_string_lossy()),
            Some("ABC".to_owned())
        );
    }

    #[test]
    fn gc_metamethods_are_refused() {
        let sb = sandbox();
        let err = eval(&sb, "setmetatable({}, { __gc = function() end })").expect_err("must fail");
        assert!(err.contains("__gc"), "{err}");
        // Other metatables are fine.
        let v = eval(&sb, "return setmetatable({}, { __index = { x = 7 } }).x").expect("eval");
        assert_eq!(v, Value::Integer(7));
    }

    #[test]
    fn bytecode_is_rejected() {
        let sb = sandbox();
        let err = eval(&sb, "\u{1b}Lua junk").expect_err("binary chunk");
        assert!(err.contains("binary") || err.contains("mode"), "{err}");
    }

    #[test]
    fn environments_are_isolated() {
        let sb = sandbox();
        eval(
            &sb,
            "string.find = nil; shared_global = 1; table.insert = nil",
        )
        .expect("eval");
        let v = eval(
            &sb,
            "return shared_global == nil and string.find ~= nil and table.insert ~= nil",
        )
        .expect("eval");
        assert_eq!(v, Value::Boolean(true));
    }

    #[test]
    fn budget_stops_infinite_loops() {
        let sb = sandbox();
        let err = eval(&sb, "while true do end").expect_err("budget");
        assert!(err.contains(BUDGET_MESSAGE), "{err}");
        // The next call has a fresh budget.
        assert_eq!(
            eval(&sb, "local x = 0 for i = 1, 1000 do x = x + i end return x").expect("eval"),
            Value::Integer(500_500)
        );
    }

    #[test]
    fn budget_survives_pcall_nesting() {
        let sb = sandbox();
        let err = eval(
            &sb,
            "while true do pcall(function() while true do pcall(function() while true do end end) end end) end",
        )
        .expect_err("budget");
        assert!(err.contains(BUDGET_MESSAGE), "{err}");
    }

    #[test]
    fn zero_budget_means_unlimited() {
        let limits = PluginLimits {
            instructions_per_call: 0,
            ..PluginLimits::default()
        };
        let sb = Sandbox::new(&limits).expect("sandbox");
        let v = eval(
            &sb,
            "local n = 0 for i = 1, 3000000 do n = n + 1 end return n",
        )
        .expect("eval");
        assert_eq!(v, Value::Integer(3_000_000));
    }

    #[test]
    fn api_table_contents() {
        let sb = sandbox();
        let v = eval(
            &sb,
            r#"
            assert(type(fastdpi.log) == "function")
            assert(type(fastdpi.match_host) == "function")
            assert(math.type(fastdpi.now_ms()) == "integer" and fastdpi.now_ms() > 1600000000000)
            assert(fastdpi.null ~= nil)
            fastdpi.log("info", "hello")
            fastdpi.log("debug", nil)
            fastdpi.log("bogus-level", { 1, 2 })
            fastdpi.log("only message")
            fastdpi.log(42)
            print("a", 1, true, nil, {})
            return fastdpi.version
            "#,
        )
        .expect("eval");
        assert_eq!(
            v.as_string().map(|s| s.to_string_lossy()),
            Some(env!("CARGO_PKG_VERSION").to_owned())
        );
    }

    #[test]
    fn match_host_from_lua() {
        let sb = sandbox();
        let v = eval(
            &sb,
            r#"
            local m = fastdpi.match_host
            assert(m("rr3.googlevideo.com", "googlevideo.com"))
            assert(not m("googlevideo.com", "*.googlevideo.com"))
            assert(m("x.discord.gg", { "example.com", 5, "discord.gg" }))
            assert(not m(nil, "example.com"))
            assert(not m("a.com", {}))
            assert(not pcall(m, "a.com", 5))
            assert(not pcall(m, 5, "a.com"))
            return true
            "#,
        )
        .expect("eval");
        assert_eq!(v, Value::Boolean(true));
    }

    #[test]
    fn summarize_strips_tracebacks() {
        let sb = sandbox();
        let err = eval(&sb, "local function f() error('boom') end f()").expect_err("error");
        assert!(err.contains("boom"), "{err}");
        assert!(!err.contains("stack traceback"), "{err}");
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        let mut s = "ééééé".to_owned();
        truncate_utf8(&mut s, 3);
        assert_eq!(s, "é…");
        let mut short = "abc".to_owned();
        truncate_utf8(&mut short, 10);
        assert_eq!(short, "abc");
    }
}

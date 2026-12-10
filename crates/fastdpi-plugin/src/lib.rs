//! Sandboxed Lua 5.4 plugin host.
//!
//! A plugin is a Lua file that returns a table:
//!
//! ```lua
//! return {
//!   name = "youtube-boost",          -- required, identifier
//!   version = "1.0.0",
//!   description = "Stronger strategy for googlevideo.com",
//!   author = "someone",
//!
//!   -- optional: called once after loading, with this plugin's settings
//!   on_load = function(settings) end,
//!
//!   -- optional: called for every intercepted first-flight packet that the
//!   -- policy matched (or would pass). Return nil to keep fastdpi's decision,
//!   -- "pass", "drop", or { strategy = "split(1) fake(ttl=4)" }.
//!   on_connection = function(ev)
//!     if ev.host and ev.host:find("googlevideo%.com$") then
//!       return { strategy = "fake(fooling=badseq, repeat=3) disorder(1, midsni)" }
//!     end
//!   end,
//!
//!   -- optional: outcome notification (success / failure detected).
//!   on_result = function(ev) fastdpi.log("info", ev.host .. " " .. tostring(ev.success)) end,
//! }
//! ```
//!
//! `ev` fields for `on_connection`: `protocol` ("tls"|"http"|"quic"|"dns"|
//! "discord"|"stun"), `host` (string|nil), `app` (exe name|nil), `pid`
//! (integer|nil), `remote_ip` (string), `remote_port`, `local_port`,
//! `strategy` (current DSL text|nil when fastdpi would pass), `level`
//! (escalation level), `payload_len`. For `on_result`: `host`, `app`,
//! `strategy`, `success` (bool), `reason` (string).
//!
//! Global API table `fastdpi`: `log(level, msg)`, `version` (string),
//! `match_host(host, pattern)` (hostlist semantics), `now_ms()`.
//!
//! Sandbox: only `string`, `table`, `math`, `utf8` and the safe base
//! functions are available (no `io`, `os`, `package`, `require`, `load`,
//! `loadfile`, `dofile`, `debug`, `collectgarbage`). Every hook call has an
//! instruction budget; exceeding it, erroring or returning a malformed value
//! yields [`Decision::Default`] and is logged. A plugin that fails 5 times in
//! a row is disabled until reload. Memory is capped per host. A plugin that
//! makes the Lua runtime itself panic (mlua can, when memory is at the
//! limit) is disabled at once, and the other plugins are loaded again into
//! a fresh Lua state: their `on_load` runs again, and what they kept in
//! Lua is gone.
//!
//! # Details
//!
//! * Each plugin has its own globals and its own copies of the library
//!   tables; plugins cannot see or alter each other. `ev` and settings
//!   tables are fresh for every call.
//! * The base functions are `assert`, `error`, `ipairs`, `next`, `pairs`,
//!   `pcall`, `xpcall`, `rawequal`, `rawget`, `rawlen`, `rawset`, `select`,
//!   `setmetatable`, `getmetatable`, `tonumber`, `tostring`, `type`,
//!   `_VERSION` and `print`, which logs at info level. `string.dump` is
//!   gone, `getmetatable` only works on tables and `setmetatable` refuses
//!   `__gc`. Plugins are loaded from source only, never bytecode.
//! * Loading the file, `on_load` and every hook call each get
//!   [`PluginLimits::instructions_per_call`] VM instructions, plus a
//!   wall-clock deadline of 1 µs per instruction (at least 50 ms) for time
//!   spent inside library functions. Pattern matching (`find`, `match`,
//!   `gmatch`, `gsub`) is charged against the same budget, so pathological
//!   patterns fail instead of hanging, and so are the C library functions
//!   whose work an argument decides (`string.rep`, `table.insert`, ...),
//!   before they run; `table.sort` compares in Lua code. `pcall` cannot
//!   catch running out.
//! * A plugin may log at most 64 lines per call, of at most 1024 bytes.
//!   Only the start of a long string, or of what `__tostring` returns, is
//!   read, and `print` stops converting arguments once the line is full.
//! * Strings the host copies out of the sandbox are bounded: `version`,
//!   `description` and `author` are cut at 1024 bytes, and over-long
//!   decisions, strategies and host patterns are refused without a copy.
//! * `fastdpi.match_host(host, pattern)` matches like a one-pattern host
//!   list: case-insensitive, trailing dot ignored, punycode-aware, `*.` and
//!   `=` prefixes. A nil host matches nothing; an invalid pattern raises an
//!   error. `fastdpi.now_ms()` is milliseconds since the Unix epoch.
//! * Zero in [`PluginLimits::instructions_per_call`] or
//!   [`PluginLimits::memory_bytes`] disables that limit.

use std::cell::Cell;
use std::io::Read;
use std::net::IpAddr;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;

use mlua::{ChunkMode, Function, Lua, Table, Value};

mod args;
mod budget;
mod pattern;
mod sandbox;

use args::{describe, root_cause, truncate_lua, type_name};
use budget::Exhaustion;
use sandbox::{LOG_TARGET, Label, Sandbox, json_to_lua};

/// Errors while loading plugins.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("failed to read plugin {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("plugin '{name}' failed to load: {message}")]
    Load { name: String, message: String },
    #[error("plugin '{name}' is invalid: {message}")]
    Invalid { name: String, message: String },
    #[error("plugin '{0}' not found")]
    NotFound(String),
}

/// Limits applied to every plugin host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginLimits {
    /// Lua VM instructions per hook call.
    pub instructions_per_call: u32,
    /// Memory limit for the whole Lua state, in bytes.
    pub memory_bytes: usize,
    /// Consecutive errors before a plugin is disabled.
    pub max_consecutive_errors: u32,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self { instructions_per_call: 200_000, memory_bytes: 32 * 1024 * 1024, max_consecutive_errors: 5 }
    }
}

/// Metadata declared by a plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInfo {
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub has_on_connection: bool,
    pub has_on_result: bool,
    /// False once disabled because of repeated errors.
    pub active: bool,
}

/// Connection event passed to `on_connection`.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionEvent<'a> {
    pub protocol: &'a str,
    pub host: Option<&'a str>,
    pub app: Option<&'a str>,
    pub pid: Option<u32>,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
    /// Strategy fastdpi is about to apply (None = it would pass).
    pub strategy: Option<&'a str>,
    pub level: usize,
    pub payload_len: usize,
}

/// Outcome event passed to `on_result`.
#[derive(Debug, Clone, Copy)]
pub struct ResultEvent<'a> {
    pub host: &'a str,
    pub app: Option<&'a str>,
    pub strategy: Option<&'a str>,
    pub success: bool,
    pub reason: &'a str,
}

/// Plugin verdict for a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Keep fastdpi's own decision.
    Default,
    /// Do not touch this packet.
    Pass,
    /// Drop this packet.
    Drop,
    /// Apply this strategy (DSL text, validated by the caller).
    Strategy(String),
}

/// Longest strategy text a plugin may return, in bytes.
const MAX_STRATEGY_LEN: usize = 4096;
/// Plugin files larger than this are refused.
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const MAX_NAME_LEN: usize = 64;
/// `version`, `description` and `author` are cut at this many bytes. The
/// host keeps them for as long as the plugin is loaded, outside the Lua
/// memory limit.
const MAX_INFO_LEN: usize = 1024;

/// True for names plugins may declare and profiles may enable: 1 to 64
/// ASCII letters, digits, `-` and `_`, and not a name Windows reserves for
/// a device (`CON`, `NUL`, `COM1`, `LPT1` and so on), since the name is
/// also the file stem in `<root>/plugins/<name>.lua`. The same rule as
/// `fastdpi_config::is_valid_name`.
pub fn is_valid_plugin_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !is_device_name(name)
}

/// `CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9` and `LPT0`-`LPT9` in any case:
/// the device names a plugin name (ASCII letters, digits, `-` and `_`)
/// can spell.
fn is_device_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    match upper.as_bytes() {
        [b'C', b'O', b'N'] | [b'P', b'R', b'N'] | [b'A', b'U', b'X'] | [b'N', b'U', b'L'] => true,
        [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit] => digit.is_ascii_digit(),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
enum Hook {
    Load,
    Connection,
    Result,
}

impl Hook {
    fn name(self) -> &'static str {
        match self {
            Hook::Load => "on_load",
            Hook::Connection => "on_connection",
            Hook::Result => "on_result",
        }
    }
}

struct Plugin {
    info: PluginInfo,
    on_connection: Option<Function>,
    on_result: Option<Function>,
    /// Consecutive failed calls.
    failures: u32,
    /// What it was loaded from, to load it again into a new Lua state.
    source: Source,
    label: Arc<Label>,
}

/// A plugin's source and settings.
struct Source {
    origin: String,
    fallback_name: String,
    text: String,
    settings: Option<serde_json::Value>,
}

/// What a plugin's chunk declared.
struct Module {
    info: PluginInfo,
    on_load: Option<Function>,
    on_connection: Option<Function>,
    on_result: Option<Function>,
}

/// One Lua state hosting any number of plugins. Not shared between threads
/// (each engine worker owns one), but `Send` so it can be moved into one.
pub struct PluginHost {
    sandbox: Sandbox,
    limits: PluginLimits,
    plugins: Vec<Plugin>,
    /// Set when a call into the Lua state panicked: the state may be left
    /// exhausted or inconsistent and is replaced ([`PluginHost::rebuild`]).
    crashed: Cell<bool>,
}

impl PluginHost {
    pub fn new(limits: PluginLimits) -> Self {
        PluginHost { sandbox: new_sandbox(&limits), limits, plugins: Vec::new(), crashed: Cell::new(false) }
    }

    /// Loads one plugin from source. `settings` is passed to `on_load` (as a
    /// Lua table converted from JSON). Name must be unique within the host.
    ///
    /// `origin` names the chunk in Lua error messages (typically the file
    /// name) and stands in for the plugin name in errors raised before the
    /// plugin has declared one. Without settings, `on_load` gets an empty
    /// table.
    pub fn load_source(
        &mut self,
        origin: &str,
        source: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<PluginInfo, PluginError> {
        self.load(origin, origin, source, settings)
    }

    /// Loads `<dir>/<name>.lua` for every name in `names`, in order.
    /// `settings(name)` supplies per-plugin settings.
    ///
    /// All or nothing: if any plugin fails, the ones loaded by this call are
    /// unloaded again and the first error is returned.
    pub fn load_named(
        &mut self,
        dir: &Path,
        names: &[String],
        settings: &dyn Fn(&str) -> Option<serde_json::Value>,
    ) -> Result<Vec<PluginInfo>, PluginError> {
        self.load_named_with(dir, names, settings, &read_plain)
    }

    /// [`load_named`](Self::load_named), with every file read by `read`
    /// (its contents, or an error of kind `NotFound` when it does not
    /// exist). The engine passes one that checks the handle it reads from,
    /// so a file swapped in after the plugins were checked is refused
    /// rather than run. Files over the size limit are refused after the
    /// read.
    pub fn load_named_with(
        &mut self,
        dir: &Path,
        names: &[String],
        settings: &dyn Fn(&str) -> Option<serde_json::Value>,
        read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> Result<Vec<PluginInfo>, PluginError> {
        let before = self.plugins.len();
        let loaded: Result<Vec<_>, _> =
            names.iter().map(|name| self.load_from_dir(dir, name, settings, read)).collect();
        if loaded.is_err() && self.plugins.len() > before {
            self.plugins.truncate(before);
            self.collect_garbage();
        }
        loaded
    }

    fn load_from_dir(
        &mut self,
        dir: &Path,
        name: &str,
        settings: &dyn Fn(&str) -> Option<serde_json::Value>,
        read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> Result<PluginInfo, PluginError> {
        if !is_valid_plugin_name(name) {
            return Err(PluginError::Invalid {
                name: name.to_owned(),
                message: "plugin names may only contain letters, digits, '-' and '_', and may not be a Windows \
                          device name such as CON or NUL"
                    .into(),
            });
        }
        let file = format!("{name}.lua");
        let path = dir.join(&file);
        let source = read_source(&path, read).map_err(|err| match err {
            ReadError::NotFound => PluginError::NotFound(name.to_owned()),
            ReadError::Io(source) => PluginError::Io { path: path.display().to_string(), source },
            ReadError::Invalid(message) => PluginError::Invalid { name: name.to_owned(), message },
        })?;
        let info = self.load(&file, name, &source, settings(name).as_ref())?;
        if info.name != name {
            tracing::warn!(target: LOG_TARGET, "{file} declares the plugin name '{}'", info.name);
        }
        Ok(info)
    }

    fn load(
        &mut self,
        origin: &str,
        fallback_name: &str,
        source: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<PluginInfo, PluginError> {
        let source = Source {
            origin: origin.to_owned(),
            fallback_name: fallback_name.to_owned(),
            text: source.to_owned(),
            settings: settings.cloned(),
        };
        let label = Arc::new(Label::new(fallback_name));
        let module = self.instantiate(&source, &label, &self.plugins);
        if self.crashed.get() {
            self.rebuild();
        }
        let module = module?;
        tracing::info!(target: LOG_TARGET, plugin = %module.info.name, version = %module.info.version, "plugin loaded");
        let info = module.info;
        self.plugins.push(Plugin {
            info: info.clone(),
            on_connection: module.on_connection,
            on_result: module.on_result,
            failures: 0,
            source,
            label,
        });
        Ok(info)
    }

    /// Evaluates a plugin's chunk and runs its `on_load`, in the current
    /// Lua state. Its name must differ from those of `others`. A panic
    /// inside the Lua runtime fails the load and sets [`Self::crashed`].
    fn instantiate(&self, source: &Source, label: &Arc<Label>, others: &[Plugin]) -> Result<Module, PluginError> {
        let fallback_name = &source.fallback_name;
        let load = || {
            let module = self.evaluate(&source.origin, fallback_name, &source.text, label)?;
            let name = module.info.name.clone();
            if others.iter().any(|p| p.info.name == name) {
                return Err(PluginError::Invalid { name, message: "a plugin with this name is already loaded".into() });
            }
            label.set_name(&name);

            if let Some(on_load) = &module.on_load {
                let lua = &self.sandbox.lua;
                let settings = match &source.settings {
                    Some(value) => json_to_lua(lua, value),
                    None => lua.create_table().map(Value::Table),
                }
                .map_err(|err| PluginError::Load {
                    name: name.clone(),
                    message: format!("invalid settings: {}", describe(&err)),
                })?;
                self.invoke(|| on_load.call::<()>(settings)).map_err(|message| PluginError::Load {
                    name: name.clone(),
                    message: format!("{} failed: {message}", Hook::Load.name()),
                })?;
            }
            Ok(module)
        };
        self.catching(load).unwrap_or_else(|message| Err(PluginError::Load { name: fallback_name.clone(), message }))
    }

    /// Runs `f`, which uses the Lua state. A panic in it (mlua panics, for
    /// one, when memory is at the limit and it cannot grow its auxiliary
    /// stack) comes back as the message to log, and marks the state as
    /// crashed.
    fn catching<R>(&self, f: impl FnOnce() -> R) -> Result<R, String> {
        panic::catch_unwind(AssertUnwindSafe(f)).map_err(|payload| {
            self.crashed.set(true);
            let what = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown panic");
            format!("panicked inside the Lua runtime: {what}")
        })
    }

    /// Replaces a crashed Lua state with a new one and loads the active
    /// plugins into it again (their `on_load` runs again; what they kept in
    /// Lua is lost). One that fails to load now, or crashes the new state
    /// too, is disabled; after a crash the reload starts over without it.
    fn rebuild(&mut self) {
        loop {
            self.crashed.set(false);
            for plugin in &mut self.plugins {
                plugin.on_connection = None;
                plugin.on_result = None;
            }
            self.sandbox = new_sandbox(&self.limits);
            let mut crashed = false;
            for mut plugin in std::mem::take(&mut self.plugins) {
                if plugin.info.active && !crashed {
                    match self.instantiate(&plugin.source, &plugin.label, &self.plugins) {
                        Ok(module) => {
                            plugin.on_connection = module.on_connection;
                            plugin.on_result = module.on_result;
                            plugin.failures = 0;
                        }
                        Err(err) => {
                            crashed = self.crashed.get();
                            disable(
                                &mut plugin,
                                &format!("because it cannot be loaded again into a new Lua state: {err}"),
                            );
                        }
                    }
                }
                self.plugins.push(plugin);
            }
            if !crashed {
                tracing::warn!(target: LOG_TARGET, "plugins restarted in a new Lua state");
                return;
            }
        }
    }

    /// Disables the plugin whose call crashed the Lua state, then replaces
    /// the state ([`Self::rebuild`]).
    fn record_crash(&mut self, index: usize, hook: Hook, message: &str) {
        let plugin = &mut self.plugins[index];
        tracing::warn!(target: LOG_TARGET, plugin = %plugin.info.name, hook = hook.name(), "{message}");
        disable(plugin, "because it crashed the Lua runtime it shares with the other plugins");
        self.rebuild();
    }

    /// Handles a failed hook call: a crash, or one more failure.
    fn failed(&mut self, index: usize, hook: Hook, message: &str) {
        if self.crashed.get() {
            self.record_crash(index, hook, message);
        } else {
            self.record_failure(index, hook, message);
        }
    }

    /// Runs a plugin chunk in a fresh environment and reads what it returned.
    fn evaluate(
        &self,
        origin: &str,
        fallback_name: &str,
        source: &str,
        label: &Arc<Label>,
    ) -> Result<Module, PluginError> {
        let load_error = |message: String| PluginError::Load { name: fallback_name.to_owned(), message };
        let env = self.sandbox.environment(label).map_err(|err| load_error(describe(&err)))?;
        let source = prepare_source(source);
        let chunk_name = format!("={}", origin.replace('\0', ""));
        let value = self
            .invoke(|| {
                self.sandbox
                    .lua
                    .load(&*source)
                    .set_name(chunk_name)
                    .set_mode(ChunkMode::Text)
                    .set_environment(env)
                    .call::<Value>(())
            })
            .map_err(load_error)?;
        let Value::Table(table) = value else {
            return Err(PluginError::Invalid {
                name: fallback_name.to_owned(),
                message: format!("the file must return a table, not {}", type_name(&value)),
            });
        };
        read_module(&self.sandbox.lua, &table, fallback_name)
    }

    /// Runs plugin code under a fresh budget. Failures come back as the
    /// message to log; so does a panic, which also marks the state as
    /// crashed ([`Self::catching`]). The budget is disarmed either way.
    fn invoke<R>(&self, call: impl FnOnce() -> mlua::Result<R>) -> Result<R, String> {
        let budget = &self.sandbox.budget;
        let armed = budget.armed(self.limits.instructions_per_call);
        let result = self.catching(call)?;
        let exhaustion = budget.exhaustion();
        drop(armed);
        match (exhaustion, result) {
            (Some(Exhaustion::Instructions), _) => {
                Err(format!("exceeded its budget of {} instructions", self.limits.instructions_per_call))
            }
            (Some(Exhaustion::Time), _) => Err("ran past its time limit".to_owned()),
            (None, Ok(value)) => Ok(value),
            (None, Err(err)) if matches!(root_cause(&err), mlua::Error::MemoryError(_)) => {
                Err(format!("ran out of memory (plugins share {} bytes)", self.limits.memory_bytes))
            }
            (None, Err(err)) => Err(describe(&err)),
        }
    }

    pub fn plugins(&self) -> Vec<PluginInfo> {
        self.plugins.iter().map(|p| p.info.clone()).collect()
    }

    /// True if any active plugin defines `on_connection` (fast path check).
    pub fn wants_connections(&self) -> bool {
        self.plugins.iter().any(|p| p.on_connection.is_some())
    }

    /// True if any active plugin defines `on_result`.
    pub fn wants_results(&self) -> bool {
        self.plugins.iter().any(|p| p.on_result.is_some())
    }

    /// Calls `on_connection` of each active plugin in load order; the first
    /// non-Default decision wins.
    pub fn on_connection(&mut self, ev: &ConnectionEvent<'_>) -> Decision {
        let mut remote_ip = None;
        for index in 0..self.plugins.len() {
            let remote_ip = remote_ip.get_or_insert_with(|| ev.remote_ip.to_string());
            match self.call_connection(index, ev, remote_ip) {
                None => {}
                Some(Ok(decision)) => {
                    self.plugins[index].failures = 0;
                    if decision != Decision::Default {
                        return decision;
                    }
                }
                Some(Err(message)) => self.failed(index, Hook::Connection, &message),
            }
        }
        Decision::Default
    }

    /// Like [`PluginHost::on_connection`], but a failing hook ends the call:
    /// its error comes back, prefixed with the plugin's name, instead of
    /// being logged and counted towards disabling the plugin. For checking
    /// plugins (`fastdpi plugin test`), where an error must not pass as the
    /// default decision.
    pub fn try_on_connection(&mut self, ev: &ConnectionEvent<'_>) -> Result<Decision, String> {
        let remote_ip = ev.remote_ip.to_string();
        for index in 0..self.plugins.len() {
            match self.call_connection(index, ev, &remote_ip) {
                None | Some(Ok(Decision::Default)) => {}
                Some(Ok(decision)) => return Ok(decision),
                Some(Err(message)) => {
                    let message = format!("{}: {message}", self.plugins[index].info.name);
                    if self.crashed.get() {
                        self.record_crash(index, Hook::Connection, &message);
                    }
                    return Err(message);
                }
            }
        }
        Ok(Decision::Default)
    }

    /// Runs one plugin's `on_connection`; None when it has none.
    fn call_connection(
        &self,
        index: usize,
        ev: &ConnectionEvent<'_>,
        remote_ip: &str,
    ) -> Option<Result<Decision, String>> {
        let hook = self.plugins[index].on_connection.as_ref()?;
        // The answer is read inside the call too: reading a string out of a
        // full state can panic as well.
        Some(
            self.invoke(|| {
                Ok(decision_from(hook.call::<Value>(connection_table(&self.sandbox.lua, ev, remote_ip)?)?))
            })
            .and_then(|decision| decision),
        )
    }

    /// Calls `on_result` of each active plugin.
    pub fn on_result(&mut self, ev: &ResultEvent<'_>) {
        for index in 0..self.plugins.len() {
            let Some(hook) = &self.plugins[index].on_result else { continue };
            match self.invoke(|| hook.call::<()>(result_table(&self.sandbox.lua, ev)?)) {
                Ok(()) => self.plugins[index].failures = 0,
                Err(message) => self.failed(index, Hook::Result, &message),
            }
        }
    }

    fn record_failure(&mut self, index: usize, hook: Hook, message: &str) {
        let limit = self.limits.max_consecutive_errors.max(1);
        let plugin = &mut self.plugins[index];
        plugin.failures += 1;
        tracing::warn!(target: LOG_TARGET, plugin = %plugin.info.name, hook = hook.name(), "{message}");
        if plugin.failures < limit {
            return;
        }
        let why = format!("after {} consecutive failures", plugin.failures);
        disable(plugin, &why);
        // Nothing references the plugin's tables any more; give their
        // memory back to the plugins that are still running.
        self.collect_garbage();
    }

    fn collect_garbage(&self) {
        // Two cycles: the first may only finish one already in progress.
        for _ in 0..2 {
            if let Err(err) = self.sandbox.lua.gc_collect() {
                tracing::debug!(target: LOG_TARGET, "plugin garbage collection failed: {err}");
            }
        }
    }
}

/// Sets up the Lua state of a host. Setup runs trusted code against a
/// fresh state with no memory cap yet, so it can only fail if the process
/// itself is out of memory.
fn new_sandbox(limits: &PluginLimits) -> Sandbox {
    Sandbox::new(limits).expect("cannot set up the Lua plugin sandbox")
}

/// Turns a plugin off until plugins are reloaded.
fn disable(plugin: &mut Plugin, why: &str) {
    plugin.info.active = false;
    plugin.on_connection = None;
    plugin.on_result = None;
    tracing::error!(
        target: LOG_TARGET,
        plugin = %plugin.info.name,
        "disabled {why}; it stays off until plugins are reloaded"
    );
}

/// Reads the metadata a plugin chunk returned. Uses raw access so no plugin
/// code runs outside a budgeted call.
fn read_module(lua: &Lua, table: &Table, fallback_name: &str) -> Result<Module, PluginError> {
    let name = match table.raw_get::<Value>("name") {
        Ok(Value::String(s)) => s.to_str().ok().filter(|n| is_valid_plugin_name(n)).map(|n| str::to_owned(&n)),
        _ => None,
    }
    .ok_or_else(|| PluginError::Invalid {
        name: fallback_name.to_owned(),
        message: "'name' must be 1 to 64 letters, digits, '-' or '_'".into(),
    })?;
    let invalid = |message: String| PluginError::Invalid { name: name.clone(), message };
    let text = |field: &str| -> Result<String, PluginError> {
        match table.raw_get::<Value>(field) {
            Ok(Value::Nil) => Ok(String::new()),
            Ok(Value::String(s)) => Ok(truncate_lua(&s, MAX_INFO_LEN)),
            Ok(number @ (Value::Integer(_) | Value::Number(_))) => {
                Ok(lua.coerce_string(number).ok().flatten().map(|s| s.to_string_lossy()).unwrap_or_default())
            }
            _ => Err(invalid(format!("'{field}' must be a string"))),
        }
    };
    let function = |field: &str| -> Result<Option<Function>, PluginError> {
        match table.raw_get::<Value>(field) {
            Ok(Value::Nil) => Ok(None),
            Ok(Value::Function(f)) => Ok(Some(f)),
            _ => Err(invalid(format!("'{field}' must be a function"))),
        }
    };
    let version = text("version")?;
    let description = text("description")?;
    let author = text("author")?;
    let on_load = function(Hook::Load.name())?;
    let on_connection = function(Hook::Connection.name())?;
    let on_result = function(Hook::Result.name())?;
    Ok(Module {
        info: PluginInfo {
            name,
            version,
            description,
            author,
            has_on_connection: on_connection.is_some(),
            has_on_result: on_result.is_some(),
            active: true,
        },
        on_load,
        on_connection,
        on_result,
    })
}

/// Makes a source file loadable as a chunk the way `lua` loads files: a
/// UTF-8 byte order mark is dropped and a `#!` first line is ignored.
fn prepare_source(source: &str) -> std::borrow::Cow<'_, str> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    if source.starts_with('#') {
        // Commenting the line out keeps line numbers in errors right.
        std::borrow::Cow::Owned(format!("--{source}"))
    } else {
        std::borrow::Cow::Borrowed(source)
    }
}

fn connection_table(lua: &Lua, ev: &ConnectionEvent<'_>, remote_ip: &str) -> mlua::Result<Table> {
    let t = lua.create_table_with_capacity(0, 10)?;
    t.raw_set("protocol", ev.protocol)?;
    t.raw_set("host", ev.host)?;
    t.raw_set("app", ev.app)?;
    t.raw_set("pid", ev.pid)?;
    t.raw_set("remote_ip", remote_ip)?;
    t.raw_set("remote_port", ev.remote_port)?;
    t.raw_set("local_port", ev.local_port)?;
    t.raw_set("strategy", ev.strategy)?;
    t.raw_set("level", ev.level)?;
    t.raw_set("payload_len", ev.payload_len)?;
    Ok(t)
}

fn result_table(lua: &Lua, ev: &ResultEvent<'_>) -> mlua::Result<Table> {
    let t = lua.create_table_with_capacity(0, 5)?;
    t.raw_set("host", ev.host)?;
    t.raw_set("app", ev.app)?;
    t.raw_set("strategy", ev.strategy)?;
    t.raw_set("success", ev.success)?;
    t.raw_set("reason", ev.reason)?;
    Ok(t)
}

/// Interprets what `on_connection` returned.
fn decision_from(value: Value) -> Result<Decision, String> {
    match value {
        Value::Nil | Value::Boolean(false) => Ok(Decision::Default),
        Value::String(s) => match s.as_bytes().as_ref() {
            b"pass" => Ok(Decision::Pass),
            b"drop" => Ok(Decision::Drop),
            _ => Err(format!("returned unknown decision \"{}\" (expected \"pass\" or \"drop\")", truncate_lua(&s, 64))),
        },
        Value::Table(t) => {
            let strategy = match t.raw_get::<Value>("strategy") {
                Ok(Value::String(s)) => Some(s),
                _ => None,
            };
            // Checked in place, before the copy: the string can be as large
            // as the memory limit.
            let text = strategy.as_ref().and_then(|s| s.to_str().ok());
            match text.as_deref().map(str::trim) {
                Some("") => Err("returned an empty strategy".to_owned()),
                Some(s) if s.len() > MAX_STRATEGY_LEN => {
                    Err(format!("returned a strategy over {MAX_STRATEGY_LEN} bytes"))
                }
                Some(s) => Ok(Decision::Strategy(s.to_owned())),
                None => Err("returned a table without a 'strategy' string".to_owned()),
            }
        }
        other => Err(format!(
            "returned a {} (expected nil, \"pass\", \"drop\" or {{ strategy = \"...\" }})",
            type_name(&other)
        )),
    }
}

enum ReadError {
    NotFound,
    Io(std::io::Error),
    Invalid(String),
}

/// Reads a plugin file by its path, no more than one byte over the size
/// limit.
fn read_plain(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_source(path: &Path, read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>) -> Result<String, ReadError> {
    let bytes = read(path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => ReadError::NotFound,
        _ => ReadError::Io(err),
    })?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES {
        return Err(ReadError::Invalid(format!("the file is larger than {MAX_SOURCE_BYTES} bytes")));
    }
    String::from_utf8(bytes).map_err(|_| ReadError::Invalid("the file is not valid UTF-8".into()))
}

/// Reads only the metadata of a plugin file (sandboxed evaluation, hooks are
/// not called). Used by `fastdpi plugin list`.
pub fn inspect_file(path: &Path) -> Result<PluginInfo, PluginError> {
    inspect_file_with(path, &read_plain)
}

/// [`inspect_file`], the file read by `read` (as
/// [`PluginHost::load_named_with`] reads it): a process with administrator
/// rights passes one that follows no link.
pub fn inspect_file_with(
    path: &Path,
    read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
) -> Result<PluginInfo, PluginError> {
    let display = path.display().to_string();
    let stem = path.file_stem().map_or_else(|| display.clone(), |s| s.to_string_lossy().into_owned());
    let origin = path.file_name().map_or_else(|| display.clone(), |s| s.to_string_lossy().into_owned());
    let source = read_source(path, read).map_err(|err| match err {
        ReadError::NotFound => PluginError::NotFound(display.clone()),
        ReadError::Io(source) => PluginError::Io { path: display.clone(), source },
        ReadError::Invalid(message) => PluginError::Invalid { name: stem.clone(), message },
    })?;
    let host = PluginHost::new(PluginLimits::default());
    let label = Arc::new(Label::new(&stem));
    host.evaluate(&origin, &stem, &source, &label).map(|module| module.info)
}

/// Template for `fastdpi plugin new <name>`.
pub fn template(name: &str) -> String {
    let comment_name: String = name.chars().map(|c| if c.is_control() { '_' } else { c }).collect();
    let quoted = lua_string_literal(name);
    format!(
        r#"-- {comment_name}: a fastdpi plugin.
--
-- Plugins run in a sandbox: the string, table, math and utf8 libraries, the
-- basic functions and the `fastdpi` table (log, version, match_host, now_ms)
-- are available; files, processes and the network are not. Each call has an
-- instruction budget, and a plugin that fails five times in a row is
-- disabled until plugins are reloaded.

local settings = {{}}

return {{
  name = {quoted},
  version = "0.1.0",
  description = "",
  author = "",

  -- Called once after loading, with [plugins.settings.{comment_name}] from the
  -- profile (an empty table when there is none).
  on_load = function(s)
    settings = s
  end,

  -- Called for each new connection the policy looked at. ev has protocol,
  -- host, app, pid, remote_ip, remote_port, local_port, strategy, level and
  -- payload_len. Return nil to keep fastdpi's decision, "pass", "drop" or
  -- {{ strategy = "split(1) fake(ttl=4)" }}.
  on_connection = function(ev)
    -- if fastdpi.match_host(ev.host, "example.com") then
    --   return {{ strategy = "split(1)" }}
    -- end
    return nil
  end,

  -- Called when fastdpi learns whether a connection worked: ev has host,
  -- app, strategy, success and reason. Uncomment to use.
  -- on_result = function(ev)
  --   fastdpi.log("info", ev.host .. ": " .. tostring(ev.success))
  -- end,
}}
"#
    )
}

/// A double-quoted Lua string literal that reads back as `text`.
fn lua_string_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for byte in text.bytes() {
        match byte {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(byte as char);
            }
            0x20..=0x7E => out.push(byte as char),
            // Decimal escapes are fixed-width so a following digit is not absorbed.
            _ => out.push_str(&format!("\\{byte:03}")),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_names() {
        for good in ["a", "youtube-boost", "my_plugin2", &"x".repeat(64)] {
            assert!(is_valid_plugin_name(good), "{good}");
        }
        for bad in ["", "has space", "dot.name", "../evil", "slash/name", "ü", &"x".repeat(65)] {
            assert!(!is_valid_plugin_name(bad), "{bad}");
        }
        // `<name>.lua` would open the device, not a file.
        for device in ["con", "NUL", "Aux", "prn", "com1", "COM9", "lpt0", "LPT3"] {
            assert!(!is_valid_plugin_name(device), "{device}");
        }
        for fine in ["console", "nul1", "com10", "lpt", "com-1", "auxiliary"] {
            assert!(is_valid_plugin_name(fine), "{fine}");
        }
    }

    #[test]
    fn string_literals_round_trip() {
        let lua = Lua::new();
        for text in ["plain", "quote\" and \\ backslash", "line\nbreak", "ünï", "\u{1}9"] {
            let back: String = lua.load(format!("return {}", lua_string_literal(text))).eval().expect("valid literal");
            assert_eq!(back, text);
        }
    }

    #[test]
    fn decisions() {
        let lua = Lua::new();
        let eval = |src: &str| decision_from(lua.load(src).eval::<Value>().expect("valid"));
        assert_eq!(eval("return nil"), Ok(Decision::Default));
        assert_eq!(eval("return false"), Ok(Decision::Default));
        assert_eq!(eval("return 'pass'"), Ok(Decision::Pass));
        assert_eq!(eval("return 'drop'"), Ok(Decision::Drop));
        assert_eq!(eval("return { strategy = '  split(1)  ' }"), Ok(Decision::Strategy("split(1)".into())));
        for bad in [
            "return 'PASS'",
            "return 'bogus'",
            "return true",
            "return 1",
            "return {}",
            "return { strategy = '' }",
            "return { strategy = 5 }",
            "return function() end",
            "return { strategy = string.rep('x', 5000) }",
        ] {
            assert!(eval(bad).is_err(), "{bad}");
        }
    }
}

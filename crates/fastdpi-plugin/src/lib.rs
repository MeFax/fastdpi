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
//! a row is disabled until reload. Memory is capped per host.
//!
//! # Details
//!
//! * **API.** `fastdpi.log(level, msg)` accepts `"trace"`, `"debug"`,
//!   `"info"`, `"warn"`/`"warning"` and `"error"` (a single argument is logged
//!   at `info`) and emits a `tracing` event with target `fastdpi::plugin` and
//!   a `plugin` field. `print(...)` is redirected to the same log at `info`.
//!   `fastdpi.match_host(host, pattern)` accepts a single pattern or a list of
//!   patterns and returns `false` for a `nil` host. `fastdpi.now_ms()` returns
//!   milliseconds since the Unix epoch. `fastdpi.null` is the placeholder for
//!   JSON `null` inside settings arrays.
//! * **Isolation.** Every plugin runs with its own global environment and
//!   private copies of the library tables, so one plugin cannot change the
//!   globals or the `string` functions another plugin sees. The string
//!   metatable is locked, `__gc` metamethods are refused and only text chunks
//!   (no precompiled bytecode) are loaded.
//! * **Settings.** The JSON settings are converted to a Lua table: objects to
//!   tables, arrays to sequences, integers to Lua integers, other numbers to
//!   floats. `null` object members are omitted (read back as `nil`) and `null`
//!   array elements become `fastdpi.null`. `on_load` always receives a table
//!   (empty without settings).
//! * **Decisions.** `nil` keeps fastdpi's decision; `"pass"` and `"drop"` are
//!   matched case-insensitively; `{ strategy = "..." }` must hold a non-empty
//!   string, which is trimmed. Anything else is logged, counts as an error and
//!   yields [`Decision::Default`].
//! * **Errors.** A successful hook call resets the plugin's consecutive error
//!   count. When a plugin is disabled its Lua values are released so the
//!   memory it held becomes available to the remaining plugins.
//! * **Limitation.** The instruction budget counts Lua VM instructions; a
//!   single long-running C library call (e.g. a pathological pattern match on
//!   a huge string) is only bounded by the memory limit, not interrupted.

use std::fs::File;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use mlua::{Function, RegistryKey, Value};

mod convert;
mod hostmatch;
mod meta;
mod sandbox;
mod template;

use sandbox::{LOG_TARGET, Sandbox, summarize_error};

/// Largest plugin source accepted, in bytes.
const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Limits of the throwaway sandbox used by [`inspect_file`].
const INSPECT_LIMITS: PluginLimits = PluginLimits {
    instructions_per_call: 100_000,
    memory_bytes: 8 * 1024 * 1024,
    max_consecutive_errors: 1,
};

/// Errors while loading plugins.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("failed to read plugin {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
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
    /// Lua VM instructions per hook call (`0` disables the budget).
    pub instructions_per_call: u32,
    /// Memory limit for the whole Lua state, in bytes (`0` = unlimited).
    pub memory_bytes: usize,
    /// Consecutive errors before a plugin is disabled (`0` = never disable).
    pub max_consecutive_errors: u32,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            instructions_per_call: 200_000,
            memory_bytes: 32 * 1024 * 1024,
            max_consecutive_errors: 5,
        }
    }
}

/// Metadata declared by a plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInfo {
    pub name: String,
    /// Declared version (`"0.0.0"` when the plugin declares none).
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

/// One loaded plugin.
struct Plugin {
    info: PluginInfo,
    /// Name shared with the log callback while the plugin runs.
    label: Arc<str>,
    /// The table the plugin returned (released once the plugin is disabled).
    table: Option<RegistryKey>,
    on_connection: Option<Function>,
    on_result: Option<Function>,
    consecutive_errors: u32,
}

/// One Lua state hosting any number of plugins. Not shared between threads
/// (each engine worker owns one), but `Send` so it can be moved into one.
pub struct PluginHost {
    plugins: Vec<Plugin>,
    limits: PluginLimits,
    /// Active plugins defining `on_connection` / `on_result`.
    connection_hooks: usize,
    result_hooks: usize,
    keys: convert::EventKeys,
    /// Declared last: owns the Lua state every handle above refers to.
    sandbox: Sandbox,
}

/// Compile-time guarantee that a host can be moved into a worker thread.
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<PluginHost>();
};

impl PluginHost {
    /// Creates an empty host with its own sandboxed Lua state.
    ///
    /// # Panics
    ///
    /// Only if the Lua runtime cannot allocate its initial state (the
    /// configured memory limit is applied afterwards and never causes this).
    pub fn new(limits: PluginLimits) -> Self {
        Self::try_new(limits).unwrap_or_else(|err| {
            panic!(
                "fastdpi-plugin: cannot initialise the Lua sandbox: {}",
                summarize_error(&err)
            )
        })
    }

    fn try_new(limits: PluginLimits) -> mlua::Result<Self> {
        let sandbox = Sandbox::new(&limits)?;
        let keys = convert::EventKeys::new(&sandbox.lua)?;
        sandbox.apply_memory_limit(limits.memory_bytes);
        Ok(Self {
            plugins: Vec::new(),
            limits,
            connection_hooks: 0,
            result_hooks: 0,
            keys,
            sandbox,
        })
    }

    /// Limits this host was created with.
    pub fn limits(&self) -> PluginLimits {
        self.limits
    }

    /// Number of loaded plugins (including disabled ones).
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// True when no plugin is loaded.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Bytes currently used by the Lua state.
    pub fn used_memory(&self) -> usize {
        self.sandbox.lua.used_memory()
    }

    /// Loads one plugin from source. `settings` is passed to `on_load` (as a
    /// Lua table converted from JSON). Name must be unique within the host.
    ///
    /// `origin` (usually the file path) names the chunk in Lua error
    /// messages; its file stem names the plugin in errors until the plugin's
    /// own name is known. Names are compared ASCII case-insensitively.
    pub fn load_source(
        &mut self,
        origin: &str,
        source: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<PluginInfo, PluginError> {
        let (table, meta) = evaluate(&self.sandbox, origin, source)?;
        if self
            .plugins
            .iter()
            .any(|p| p.info.name.eq_ignore_ascii_case(&meta.name))
        {
            return Err(PluginError::Invalid {
                name: meta.name,
                message: "a plugin with this name is already loaded".to_owned(),
            });
        }

        let label: Arc<str> = Arc::from(meta.name.as_str());
        if let Some(on_load) = &meta.on_load {
            let lua = &self.sandbox.lua;
            let arg =
                convert::settings_to_lua(lua, settings).map_err(|err| PluginError::Invalid {
                    name: meta.name.clone(),
                    message: format!("unusable settings: {}", summarize_error(&err)),
                })?;
            self.sandbox
                .call(&label, on_load, arg)
                .map_err(|message| PluginError::Load {
                    name: meta.name.clone(),
                    message: format!("on_load: {message}"),
                })?;
        }

        let table = self
            .sandbox
            .lua
            .create_registry_value(table)
            .map_err(|err| PluginError::Load {
                name: meta.name.clone(),
                message: summarize_error(&err),
            })?;
        let info = info_from(&meta);
        if info.has_on_connection {
            self.connection_hooks += 1;
        }
        if info.has_on_result {
            self.result_hooks += 1;
        }
        tracing::info!(target: LOG_TARGET, plugin = %info.name, version = %info.version, "plugin loaded");
        self.plugins.push(Plugin {
            info: info.clone(),
            label,
            table: Some(table),
            on_connection: meta.on_connection,
            on_result: meta.on_result,
            consecutive_errors: 0,
        });
        Ok(info)
    }

    /// Loads `<dir>/<name>.lua` for every name in `names`, in order.
    /// `settings(name)` supplies per-plugin settings.
    ///
    /// Loading is all-or-nothing: on the first error every plugin loaded by
    /// this call is unloaded again and the error is returned. Names that are
    /// not valid plugin names (see [`is_valid_plugin_name`]) are rejected
    /// before touching the file system, a missing file is
    /// [`PluginError::NotFound`].
    pub fn load_named(
        &mut self,
        dir: &Path,
        names: &[String],
        settings: &dyn Fn(&str) -> Option<serde_json::Value>,
    ) -> Result<Vec<PluginInfo>, PluginError> {
        let start = self.plugins.len();
        let mut loaded = Vec::with_capacity(names.len());
        for name in names {
            match self.load_one_named(dir, name, settings) {
                Ok(info) => loaded.push(info),
                Err(err) => {
                    self.unload_from(start);
                    return Err(err);
                }
            }
        }
        Ok(loaded)
    }

    fn load_one_named(
        &mut self,
        dir: &Path,
        name: &str,
        settings: &dyn Fn(&str) -> Option<serde_json::Value>,
    ) -> Result<PluginInfo, PluginError> {
        if !is_valid_plugin_name(name) {
            return Err(PluginError::Invalid {
                name: name.to_owned(),
                message: "not a valid plugin name (ASCII letters, digits, '-' and '_')".to_owned(),
            });
        }
        let path = dir.join(format!("{name}.lua"));
        let origin = path.display().to_string();
        let source = match read_source(&path) {
            Ok(source) => source,
            Err(SourceError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(PluginError::NotFound(name.to_owned()));
            }
            Err(err) => return Err(err.into_plugin_error(&origin, name)),
        };
        let plugin_settings = settings(name);
        let info = self.load_source(&origin, &source, plugin_settings.as_ref())?;
        if !info.name.eq_ignore_ascii_case(name) {
            tracing::warn!(
                target: LOG_TARGET,
                plugin = %info.name,
                file = %origin,
                "plugin file name does not match the declared plugin name"
            );
        }
        Ok(info)
    }

    /// Unloads every plugin at index `start` and later.
    fn unload_from(&mut self, start: usize) {
        if start >= self.plugins.len() {
            return;
        }
        for plugin in self.plugins.drain(start..) {
            if plugin.info.active {
                if plugin.info.has_on_connection {
                    self.connection_hooks = self.connection_hooks.saturating_sub(1);
                }
                if plugin.info.has_on_result {
                    self.result_hooks = self.result_hooks.saturating_sub(1);
                }
            }
            if let Some(key) = plugin.table {
                // Only fails for keys of another state, which cannot happen.
                let _ = self.sandbox.lua.remove_registry_value(key);
            }
        }
        let _ = self.sandbox.lua.gc_collect();
    }

    pub fn plugins(&self) -> Vec<PluginInfo> {
        self.plugins.iter().map(|p| p.info.clone()).collect()
    }

    /// True if any active plugin defines `on_connection` (fast path check).
    pub fn wants_connections(&self) -> bool {
        self.connection_hooks > 0
    }

    /// True if any active plugin defines `on_result`.
    pub fn wants_results(&self) -> bool {
        self.result_hooks > 0
    }

    /// Calls `on_connection` of each active plugin in load order; the first
    /// non-Default decision wins.
    pub fn on_connection(&mut self, ev: &ConnectionEvent<'_>) -> Decision {
        if self.connection_hooks == 0 {
            return Decision::Default;
        }
        let values = match convert::connection_values(&self.sandbox.lua, ev) {
            Ok(values) => values,
            Err(err) => {
                tracing::warn!(target: LOG_TARGET, error = %summarize_error(&err), "cannot build plugin connection event");
                return Decision::Default;
            }
        };
        for index in 0..self.plugins.len() {
            let outcome = {
                let Some(plugin) = self.plugins.get(index) else {
                    break;
                };
                let Some(func) = plugin.on_connection.as_ref().filter(|_| plugin.info.active)
                else {
                    continue;
                };
                convert::event_table(&self.sandbox.lua, &self.keys.connection, &values)
                    .map_err(|err| summarize_error(&err))
                    .and_then(|event| self.sandbox.call(&plugin.label, func, event))
                    .and_then(|ret| convert::parse_decision(&ret))
            };
            match outcome {
                Ok(decision) => {
                    self.record_success(index);
                    if decision != Decision::Default {
                        return decision;
                    }
                }
                Err(message) => self.record_failure(index, "on_connection", &message),
            }
        }
        Decision::Default
    }

    /// Calls `on_result` of each active plugin.
    pub fn on_result(&mut self, ev: &ResultEvent<'_>) {
        if self.result_hooks == 0 {
            return;
        }
        let values = match convert::result_values(&self.sandbox.lua, ev) {
            Ok(values) => values,
            Err(err) => {
                tracing::warn!(target: LOG_TARGET, error = %summarize_error(&err), "cannot build plugin result event");
                return;
            }
        };
        for index in 0..self.plugins.len() {
            let outcome = {
                let Some(plugin) = self.plugins.get(index) else {
                    break;
                };
                let Some(func) = plugin.on_result.as_ref().filter(|_| plugin.info.active) else {
                    continue;
                };
                convert::event_table(&self.sandbox.lua, &self.keys.result, &values)
                    .map_err(|err| summarize_error(&err))
                    .and_then(|event| self.sandbox.call(&plugin.label, func, event))
            };
            match outcome {
                Ok(_) => self.record_success(index),
                Err(message) => self.record_failure(index, "on_result", &message),
            }
        }
    }

    fn record_success(&mut self, index: usize) {
        if let Some(plugin) = self.plugins.get_mut(index) {
            plugin.consecutive_errors = 0;
        }
    }

    fn record_failure(&mut self, index: usize, hook: &'static str, message: &str) {
        let max = self.limits.max_consecutive_errors;
        let Some(plugin) = self.plugins.get_mut(index) else {
            return;
        };
        plugin.consecutive_errors = plugin.consecutive_errors.saturating_add(1);
        tracing::warn!(
            target: LOG_TARGET,
            plugin = %plugin.info.name,
            hook,
            consecutive_errors = plugin.consecutive_errors,
            "plugin hook failed: {message}"
        );
        if max > 0 && plugin.consecutive_errors >= max {
            self.disable(index);
        }
    }

    /// Disables a plugin until reload and releases its Lua values.
    fn disable(&mut self, index: usize) {
        let Some(plugin) = self.plugins.get_mut(index) else {
            return;
        };
        if !plugin.info.active {
            return;
        }
        plugin.info.active = false;
        if plugin.info.has_on_connection {
            self.connection_hooks = self.connection_hooks.saturating_sub(1);
        }
        if plugin.info.has_on_result {
            self.result_hooks = self.result_hooks.saturating_sub(1);
        }
        plugin.on_connection = None;
        plugin.on_result = None;
        tracing::error!(
            target: LOG_TARGET,
            plugin = %plugin.info.name,
            consecutive_errors = plugin.consecutive_errors,
            "plugin disabled after repeated errors (until plugins are reloaded)"
        );
        if let Some(key) = plugin.table.take() {
            let _ = self.sandbox.lua.remove_registry_value(key);
        }
        let _ = self.sandbox.lua.gc_collect();
    }
}

impl std::fmt::Debug for PluginHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginHost")
            .field("limits", &self.limits)
            .field(
                "plugins",
                &self.plugins.iter().map(|p| &p.info).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// True when `name` is acceptable as a plugin name: 1-64 ASCII letters,
/// digits, `-` or `_`, starting with a letter or digit. Plugin files are
/// `<name>.lua`, so valid names are also safe file names.
pub fn is_valid_plugin_name(name: &str) -> bool {
    meta::is_valid_name(name)
}

/// Reads only the metadata of a plugin file (sandboxed evaluation, hooks are
/// not called). Used by `fastdpi plugin list`.
///
/// The file is evaluated in a throwaway sandbox with a tight instruction
/// budget and memory limit; `on_load` is not called.
pub fn inspect_file(path: &Path) -> Result<PluginInfo, PluginError> {
    let origin = path.display().to_string();
    let label = origin_label(&origin).to_owned();
    let source = read_source(path).map_err(|err| err.into_plugin_error(&origin, &label))?;
    let sandbox = Sandbox::new(&INSPECT_LIMITS).map_err(|err| PluginError::Load {
        name: label,
        message: summarize_error(&err),
    })?;
    sandbox.apply_memory_limit(INSPECT_LIMITS.memory_bytes);
    let (_table, meta) = evaluate(&sandbox, &origin, &source)?;
    Ok(info_from(&meta))
}

/// Template for `fastdpi plugin new <name>`.
pub fn template(name: &str) -> String {
    template::render(name)
}

/// Evaluates a plugin chunk and validates the metadata it returns.
fn evaluate(
    sandbox: &Sandbox,
    origin: &str,
    source: &str,
) -> Result<(mlua::Table, meta::Meta), PluginError> {
    let label = origin_label(origin);
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    if source.len() > MAX_SOURCE_BYTES {
        return Err(PluginError::Invalid {
            name: label.to_owned(),
            message: format!(
                "plugin source is larger than {} MiB",
                MAX_SOURCE_BYTES / (1024 * 1024)
            ),
        });
    }
    let label_arc: Arc<str> = Arc::from(label);
    let value = sandbox
        .eval_chunk(&format!("@{origin}"), &label_arc, source)
        .map_err(|message| PluginError::Load {
            name: label.to_owned(),
            message,
        })?;
    let Value::Table(table) = value else {
        return Err(PluginError::Invalid {
            name: label.to_owned(),
            message: format!("the plugin must return a table, got {}", value.type_name()),
        });
    };
    let meta = meta::read(&table, label)?;
    Ok((table, meta))
}

fn info_from(meta: &meta::Meta) -> PluginInfo {
    PluginInfo {
        name: meta.name.clone(),
        version: meta.version.clone(),
        description: meta.description.clone(),
        author: meta.author.clone(),
        has_on_connection: meta.on_connection.is_some(),
        has_on_result: meta.on_result.is_some(),
        active: true,
    }
}

/// Short name for an origin: the file stem of a path, else the origin.
fn origin_label(origin: &str) -> &str {
    Path::new(origin)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or(origin)
}

/// Why a plugin file could not be read.
enum SourceError {
    Io(std::io::Error),
    TooLarge,
    NotUtf8,
}

impl SourceError {
    fn into_plugin_error(self, path: &str, name: &str) -> PluginError {
        match self {
            Self::Io(source) => PluginError::Io {
                path: path.to_owned(),
                source,
            },
            Self::TooLarge => PluginError::Invalid {
                name: name.to_owned(),
                message: format!(
                    "plugin file is larger than {} MiB",
                    MAX_SOURCE_BYTES / (1024 * 1024)
                ),
            },
            Self::NotUtf8 => PluginError::Invalid {
                name: name.to_owned(),
                message: "plugin file is not valid UTF-8".to_owned(),
            },
        }
    }
}

/// Reads a plugin file, refusing files over [`MAX_SOURCE_BYTES`] without
/// reading them completely.
fn read_source(path: &Path) -> Result<String, SourceError> {
    let file = File::open(path).map_err(SourceError::Io)?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_SOURCE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(4);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(SourceError::Io)?;
    const BOM: &[u8] = b"\xEF\xBB\xBF";
    if bytes.starts_with(BOM) {
        bytes.drain(..BOM.len());
    }
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(SourceError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| SourceError::NotUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_labels() {
        assert_eq!(
            origin_label("C:\\fastdpi\\plugins\\sni-logger.lua"),
            "sni-logger"
        );
        assert_eq!(origin_label("plugins/x.lua"), "x");
        assert_eq!(origin_label("inline"), "inline");
        assert_eq!(origin_label(""), "");
    }

    #[test]
    fn default_limits_are_stable() {
        let limits = PluginLimits::default();
        assert_eq!(limits.instructions_per_call, 200_000);
        assert_eq!(limits.memory_bytes, 32 * 1024 * 1024);
        assert_eq!(limits.max_consecutive_errors, 5);
    }

    #[test]
    fn host_debug_output() {
        let host = PluginHost::new(PluginLimits::default());
        let text = format!("{host:?}");
        assert!(text.contains("PluginHost"));
    }
}

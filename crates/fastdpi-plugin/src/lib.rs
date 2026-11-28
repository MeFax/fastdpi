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

use std::net::IpAddr;
use std::path::Path;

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

/// One Lua state hosting any number of plugins. Not shared between threads
/// (each engine worker owns one), but `Send` so it can be moved into one.
pub struct PluginHost {
    // implementation-defined: mlua::Lua + per-plugin registry keys/state
    _private: (),
}

impl PluginHost {
    pub fn new(limits: PluginLimits) -> Self {
        let _ = limits;
        todo!("fastdpi-plugin: PluginHost::new")
    }

    /// Loads one plugin from source. `settings` is passed to `on_load` (as a
    /// Lua table converted from JSON). Name must be unique within the host.
    pub fn load_source(&mut self, origin: &str, source: &str, settings: Option<&serde_json::Value>) -> Result<PluginInfo, PluginError> {
        let _ = (origin, source, settings);
        todo!("fastdpi-plugin: load_source")
    }

    /// Loads `<dir>/<name>.lua` for every name in `names`, in order.
    /// `settings(name)` supplies per-plugin settings.
    pub fn load_named(
        &mut self,
        dir: &Path,
        names: &[String],
        settings: &dyn Fn(&str) -> Option<serde_json::Value>,
    ) -> Result<Vec<PluginInfo>, PluginError> {
        let _ = (dir, names, settings);
        todo!("fastdpi-plugin: load_named")
    }

    pub fn plugins(&self) -> Vec<PluginInfo> {
        todo!("fastdpi-plugin: plugins")
    }

    /// True if any active plugin defines `on_connection` (fast path check).
    pub fn wants_connections(&self) -> bool {
        todo!("fastdpi-plugin: wants_connections")
    }

    /// True if any active plugin defines `on_result`.
    pub fn wants_results(&self) -> bool {
        todo!("fastdpi-plugin: wants_results")
    }

    /// Calls `on_connection` of each active plugin in load order; the first
    /// non-Default decision wins.
    pub fn on_connection(&mut self, ev: &ConnectionEvent<'_>) -> Decision {
        let _ = ev;
        todo!("fastdpi-plugin: on_connection")
    }

    /// Calls `on_result` of each active plugin.
    pub fn on_result(&mut self, ev: &ResultEvent<'_>) {
        let _ = ev;
        todo!("fastdpi-plugin: on_result")
    }
}

/// Reads only the metadata of a plugin file (sandboxed evaluation, hooks are
/// not called). Used by `fastdpi plugin list`.
pub fn inspect_file(path: &Path) -> Result<PluginInfo, PluginError> {
    let _ = path;
    todo!("fastdpi-plugin: inspect_file")
}

/// Template for `fastdpi plugin new <name>`.
pub fn template(name: &str) -> String {
    let _ = name;
    todo!("fastdpi-plugin: template")
}

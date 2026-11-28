//! Configuration model of fastdpi: profiles, the global config file and the
//! on-disk layout.
//!
//! Profiles are TOML documents (kebab-case keys). Built-in profiles are
//! embedded from `crates/fastdpi-config/profiles/*.toml`; user profiles live in
//! `<root>/profiles/<name>.toml` and override built-ins of the same name. A
//! profile may `extends = "<other>"`: the base is loaded first and the child
//! TOML table is deep-merged on top (tables merge recursively, arrays and
//! scalars replace). Cycles are an error.
//!
//! Every struct uses `#[serde(default)]`, so a profile only needs the keys it
//! changes, and `deny_unknown_fields` so typos are reported.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub mod builtin;
pub mod paths;
pub mod ports;
pub mod store;

pub use paths::Paths;
pub use ports::PortSet;
pub use store::{ProfileEntry, ProfileSource, ProfileStore};

/// Errors from loading, parsing or validating configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error on {path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error("invalid TOML in {origin}: {message}")]
    Parse { origin: String, message: String },
    #[error("profile '{0}' not found")]
    NotFound(String),
    #[error("profile inheritance cycle: {0}")]
    Cycle(String),
    #[error("invalid profile name '{0}' (use letters, digits, '-' and '_')")]
    InvalidName(String),
    #[error("{field}: {message}")]
    Invalid { field: String, message: String },
    #[error("cannot modify built-in profile '{0}'; create a copy with `fastdpi profile new <name> --from {0}`")]
    BuiltinReadOnly(String),
}

/// A strategy in DSL text form. Kept as text in the config model so that the
/// config crate does not need to interpret it; call [`StrategySpec::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StrategySpec(pub String);

impl StrategySpec {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn parse(&self) -> Result<fastdpi_desync::Strategy, fastdpi_desync::StrategyError> {
        self.0.parse()
    }
}

impl From<&str> for StrategySpec {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// A complete profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Profile {
    pub name: String,
    pub description: String,
    /// Name of the base profile, if any (resolved by [`ProfileStore::load`]).
    pub extends: Option<String>,
    pub scope: Scope,
    pub targets: Targets,
    pub tls: TcpRule,
    pub http: TcpRule,
    pub quic: QuicRule,
    pub voice: VoiceRule,
    pub dns: DnsConfig,
    pub auto: AutoConfig,
    pub anticheat: AntiCheatConfig,
    pub plugins: PluginsConfig,
    pub advanced: Advanced,
}

impl Default for Profile {
    /// Identical to the built-in `default` profile.
    fn default() -> Self {
        todo!("fastdpi-config: Profile::default")
    }
}

impl Profile {
    /// Semantic validation: every strategy parses, ports are non-empty when
    /// the rule is enabled, app names look like executables, DNS upstream is
    /// set when mode is redirect, numbers are in range, plugin names are
    /// valid identifiers. Returns non-fatal warnings on success (e.g.
    /// `targets.all = true` combined with `scope.mode = "global"`).
    pub fn validate(&self) -> Result<Vec<String>, ConfigError> {
        todo!("fastdpi-config: Profile::validate")
    }

    /// Serializes to pretty TOML (round-trips through [`parse_profile`]).
    pub fn to_toml(&self) -> String {
        todo!("fastdpi-config: Profile::to_toml")
    }
}

/// Parses one profile document without resolving `extends`.
pub fn parse_profile(toml_text: &str, origin: &str) -> Result<Profile, ConfigError> {
    let _ = (toml_text, origin);
    todo!("fastdpi-config: parse_profile")
}

/// Returns true for names made of ASCII letters, digits, '-' and '_' (1..=64).
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Which processes are affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ScopeMode {
    /// All processes (minus `exclude-apps`).
    #[default]
    Global,
    /// Only the processes listed in `apps`.
    Apps,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Scope {
    pub mode: ScopeMode,
    /// Executable file names (`chrome.exe`) matched case-insensitively. A
    /// trailing `*` is a prefix wildcard (`Discord*`).
    pub apps: Vec<String>,
    /// Never touch these executables (applies in both modes).
    pub exclude_apps: Vec<String>,
}

/// Which destinations are affected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Targets {
    /// Apply to every hostname (minus `exclude`).
    pub all: bool,
    /// Built-in list names (`discord`) or paths to list files (absolute, or
    /// relative to `<root>/lists`).
    pub lists: Vec<String>,
    /// Inline patterns (hostlist syntax).
    pub domains: Vec<String>,
    /// Patterns that are never touched.
    pub exclude: Vec<String>,
    /// Automatically add hosts that look blocked (smart mode).
    pub auto_hostlist: bool,
}

impl Default for Targets {
    /// `all=false, lists=["discord"], auto-hostlist=true`
    fn default() -> Self {
        Self { all: false, lists: vec!["discord".into()], domains: vec![], exclude: vec![], auto_hostlist: true }
    }
}

/// Rule for a TCP protocol (TLS on 443, HTTP on 80, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TcpRule {
    pub enabled: bool,
    pub ports: PortSet,
    /// Primary strategy (escalation level 0).
    pub strategy: StrategySpec,
    /// Escalation chain used by auto mode when the primary fails.
    pub fallback: Vec<StrategySpec>,
}

impl Default for TcpRule {
    /// TLS defaults: enabled, ports 443, strategy `fake(ttl=auto) disorder(2)`
    /// with a sensible fallback chain. (The HTTP rule of the default profile
    /// overrides ports/strategy.)
    fn default() -> Self {
        todo!("fastdpi-config: TcpRule::default")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum QuicAction {
    /// Leave QUIC alone.
    Pass,
    /// Drop Initial packets to targeted hosts (browsers fall back to TCP).
    #[default]
    Block,
    /// Apply `strategy` to Initial packets.
    Desync,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct QuicRule {
    pub enabled: bool,
    pub ports: PortSet,
    pub action: QuicAction,
    pub strategy: StrategySpec,
}

impl Default for QuicRule {
    /// enabled, ports 443, action block, strategy `fake(repeat=6)`
    fn default() -> Self {
        todo!("fastdpi-config: QuicRule::default")
    }
}

/// Voice/RTC UDP handling (Discord IP discovery, STUN).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VoiceRule {
    pub enabled: bool,
    pub discord: bool,
    pub stun: bool,
    pub ports: PortSet,
    pub strategy: StrategySpec,
}

impl Default for VoiceRule {
    /// disabled, discord+stun, ports 19294-19344,50000-65535,
    /// strategy `fake(repeat=6, ttl=auto)`
    fn default() -> Self {
        todo!("fastdpi-config: VoiceRule::default")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Off,
    /// Rewrite plain DNS queries (UDP/53) to `upstream` (typically a resolver
    /// on a non-standard port that ISP interception does not see).
    Redirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnsConfig {
    pub mode: DnsMode,
    /// IPv4 upstream, default `77.88.8.8:1253`.
    pub upstream: SocketAddr,
    /// Optional IPv6 upstream; IPv6 queries pass untouched when unset.
    pub upstream_v6: Option<SocketAddr>,
    /// Only redirect queries for targeted hosts (otherwise all queries).
    pub only_targets: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self { mode: DnsMode::Off, upstream: "77.88.8.8:1253".parse().unwrap(), upstream_v6: None, only_targets: true }
    }
}

/// Adaptive ("smart") behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AutoConfig {
    /// Escalate along the fallback chain when failures are detected.
    pub enabled: bool,
    /// Persist learned per-host levels across restarts.
    pub learn: bool,
    /// Failures (within `window`) before escalating a host one level.
    pub fail_threshold: u32,
    /// Seconds in which failures are counted.
    pub window: u64,
    /// A RST shortly after our ClientHello counts as a failure.
    pub reset_is_failure: bool,
    /// A retransmitted ClientHello counts as a failure.
    pub retransmit_is_failure: bool,
}

impl Default for AutoConfig {
    fn default() -> Self {
        Self { enabled: true, learn: true, fail_threshold: 2, window: 120, reset_is_failure: true, retransmit_is_failure: true }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AntiCheatMode {
    Off,
    /// Suspend packet interception (and optionally unload the WinDivert
    /// driver) while any listed process is running.
    #[default]
    Pause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AntiCheatConfig {
    pub mode: AntiCheatMode,
    /// Also stop the WinDivert driver service while paused.
    pub unload_driver: bool,
    /// Executable names that trigger the pause (case-insensitive).
    pub processes: Vec<String>,
    /// Seconds to wait after the last trigger process exits before resuming.
    pub resume_delay: u64,
}

impl Default for AntiCheatConfig {
    /// mode pause, unload-driver true, resume-delay 10, processes = the
    /// known kernel anti-cheat user-mode components (EasyAntiCheat*,
    /// BEService*, vgc.exe, FACEIT*, EAAntiCheat*, ...), see
    /// [`builtin::ANTICHEAT_PROCESSES`].
    fn default() -> Self {
        Self {
            mode: AntiCheatMode::Pause,
            unload_driver: true,
            processes: builtin::ANTICHEAT_PROCESSES.iter().map(|s| s.to_string()).collect(),
            resume_delay: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PluginsConfig {
    /// Plugin names (`<root>/plugins/<name>.lua`) to load, in order.
    pub enabled: Vec<String>,
    /// Free-form per-plugin settings: `[plugins.settings.<name>]`.
    pub settings: toml::Table,
}

/// Engine tuning knobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Advanced {
    /// Packet worker threads (1..=16).
    pub workers: usize,
    /// WinDivert queue length (packets).
    pub queue_length: u64,
    /// WinDivert queue time (ms).
    pub queue_time: u64,
    /// TTL for `ttl=auto` fakes when the hop count is unknown.
    pub fallback_ttl: u8,
    /// Maximum tracked flows (LRU-evicted).
    pub max_flows: usize,
    /// WinDivert handle priority.
    pub priority: i16,
}

impl Default for Advanced {
    fn default() -> Self {
        Self { workers: 2, queue_length: 8192, queue_time: 2000, fallback_ttl: 5, max_flows: 65536, priority: 0 }
    }
}

/// Global settings stored in `<root>/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeneralConfig {
    /// Profile used by `fastdpi run/start/on` when none is given.
    pub default_profile: String,
    /// Global toggle hotkey such as `ctrl+alt+f12` (interactive daemon only).
    pub hotkey: Option<String>,
    /// tracing filter, e.g. `info` or `fastdpi_engine=debug`.
    pub log_level: String,
    /// Write a rotating log file under `<root>/logs`.
    pub log_to_file: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self { default_profile: "default".into(), hotkey: None, log_level: "info".into(), log_to_file: true }
    }
}

impl GeneralConfig {
    /// Loads `path`, returning defaults when the file does not exist.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let _ = path;
        todo!("fastdpi-config: GeneralConfig::load")
    }
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let _ = path;
        todo!("fastdpi-config: GeneralConfig::save")
    }
}

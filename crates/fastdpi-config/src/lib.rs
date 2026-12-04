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
//!
//! Keys missing from a profile take the value of the built-in `default`
//! profile (which is what [`Profile::default`] returns). For most sections
//! that is simply the section type's `Default`; `[http]` and `[targets]` are
//! completed from the default profile's values instead (an `[http]` table
//! that only sets `strategy` keeps port 80, not the TLS port 443).

use serde::{Deserialize, Deserializer, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub mod builtin;
mod fsutil;
mod merge;
pub mod paths;
pub mod ports;
pub mod store;
mod template;
mod validate;

pub use paths::Paths;
pub use ports::PortSet;
pub use store::{MAX_EXTENDS_DEPTH, ProfileEntry, ProfileSource, ProfileStore};

/// Errors from loading, parsing or validating configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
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
    #[error(
        "cannot modify built-in profile '{0}'; create a copy with `fastdpi profile new <name> --from {0}`"
    )]
    BuiltinReadOnly(String),
}

impl ConfigError {
    fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.into(),
            message: message.into(),
        }
    }

    fn parse(origin: &str, err: &toml::de::Error) -> Self {
        Self::Parse {
            origin: origin.to_owned(),
            message: err.to_string().trim_end().to_owned(),
        }
    }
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

impl std::fmt::Display for StrategySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Description of the built-in `default` profile.
const DEFAULT_DESCRIPTION: &str =
    "Balanced: curated lists + auto-hostlist, fake+disorder for TLS, QUIC blocked for targets";

/// A complete profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Profile {
    /// Profile name. Empty when the document does not set it;
    /// [`ProfileStore::load`] always fills it in.
    #[serde(default)]
    pub name: String,
    /// One-line summary shown by `fastdpi profile list` (empty when unset).
    #[serde(default)]
    pub description: String,
    /// Name of the base profile, if any (resolved by [`ProfileStore::load`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    pub scope: Scope,
    /// Missing keys are taken from the `default` profile's targets.
    #[serde(deserialize_with = "de_targets")]
    pub targets: Targets,
    pub tls: TcpRule,
    /// Missing keys are taken from the HTTP defaults
    /// ([`TcpRule::http_default`]), not from `TcpRule::default()`.
    #[serde(deserialize_with = "de_http")]
    pub http: TcpRule,
    pub quic: QuicRule,
    pub voice: VoiceRule,
    pub dns: DnsConfig,
    pub auto: AutoConfig,
    pub anticheat: AntiCheatConfig,
    pub plugins: PluginsConfig,
    pub advanced: Advanced,
}

/// Targets of the built-in `default` profile.
fn default_targets() -> Targets {
    Targets {
        lists: vec!["discord".into(), "youtube".into(), "common".into()],
        ..Targets::default()
    }
}

fn de_targets<'de, D: Deserializer<'de>>(d: D) -> Result<Targets, D::Error> {
    merge::overlay(&default_targets(), d)
}

fn de_http<'de, D: Deserializer<'de>>(d: D) -> Result<TcpRule, D::Error> {
    merge::overlay(&TcpRule::http_default(), d)
}

impl Default for Profile {
    /// Identical to the built-in `default` profile.
    fn default() -> Self {
        Self {
            name: "default".into(),
            description: DEFAULT_DESCRIPTION.into(),
            extends: None,
            scope: Scope::default(),
            targets: default_targets(),
            tls: TcpRule::default(),
            http: TcpRule::http_default(),
            quic: QuicRule::default(),
            voice: VoiceRule::default(),
            dns: DnsConfig::default(),
            auto: AutoConfig::default(),
            anticheat: AntiCheatConfig::default(),
            plugins: PluginsConfig::default(),
            advanced: Advanced::default(),
        }
    }
}

impl Profile {
    /// Semantic validation: every strategy parses, ports are non-empty when
    /// the rule is enabled, app names look like executables, DNS upstream is
    /// set when mode is redirect, numbers are in range, plugin names are
    /// valid identifiers. Returns non-fatal warnings on success (e.g.
    /// `targets.all = true` combined with `scope.mode = "global"`).
    pub fn validate(&self) -> Result<Vec<String>, ConfigError> {
        let mut warnings = self.validate_structure()?;
        validate::strategies(self, &mut warnings)?;
        Ok(warnings)
    }

    /// Every check of [`Profile::validate`] except parsing the strategy
    /// texts (names, ports, ranges, app names, DNS, plugins, ...). Useful
    /// when the strategies are checked separately, e.g. by compiling them.
    pub fn validate_structure(&self) -> Result<Vec<String>, ConfigError> {
        validate::structure(self)
    }

    /// Serializes to pretty TOML (round-trips through [`parse_profile`]).
    pub fn to_toml(&self) -> String {
        // Every field is representable in TOML (no `None` is serialized, maps
        // have string keys), so this cannot fail in practice; never panic.
        toml::to_string_pretty(self)
            .unwrap_or_else(|e| format!("# failed to serialize profile: {e}\n"))
    }
}

/// Parses one profile document without resolving `extends`.
pub fn parse_profile(toml_text: &str, origin: &str) -> Result<Profile, ConfigError> {
    toml::from_str(toml_text).map_err(|e| ConfigError::parse(origin, &e))
}

/// Returns true for names made of ASCII letters, digits, '-' and '_' (1..=64).
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
        Self {
            all: false,
            lists: vec!["discord".into()],
            domains: vec![],
            exclude: vec![],
            auto_hostlist: true,
        }
    }
}

/// Primary TLS strategy of the default profile (GoodbyeDPI `-5`).
const TLS_STRATEGY: &str = "fake(ttl=auto) disorder(2)";
/// TLS escalation chain of the default profile, gentle to heavy.
const TLS_FALLBACK: &[&str] = &[
    "fake(fooling=badseq|badsum) disorder(2)",
    "fakedsplit(midsni, fooling=md5sig)",
    "fake(fooling=md5sig, repeat=2) disorder(1, midsni)",
    "fake(ttl=auto, repeat=3) ipfrag(24)",
];
/// Primary HTTP strategy of the default profile.
const HTTP_STRATEGY: &str = "hostcase split(host+1)";
/// HTTP escalation chain of the default profile.
const HTTP_FALLBACK: &[&str] = &[
    "hostmixcase hostspace split(method+2)",
    "fake(fooling=badsum) split(host+1)",
];

fn specs(texts: &[&str]) -> Vec<StrategySpec> {
    texts.iter().map(|&s| StrategySpec::from(s)).collect()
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
        Self {
            enabled: true,
            ports: PortSet::single(443),
            strategy: TLS_STRATEGY.into(),
            fallback: specs(TLS_FALLBACK),
        }
    }
}

impl TcpRule {
    /// HTTP defaults: enabled, ports 80, strategy `hostcase split(host+1)`
    /// with a host-tampering / fake fallback chain. This is the `[http]`
    /// rule of the default profile and the base a partial `[http]` table is
    /// completed from.
    pub fn http_default() -> Self {
        Self {
            enabled: true,
            ports: PortSet::single(80),
            strategy: HTTP_STRATEGY.into(),
            fallback: specs(HTTP_FALLBACK),
        }
    }

    /// The escalation chain `[strategy, fallback...]`.
    pub fn chain(&self) -> impl Iterator<Item = &StrategySpec> {
        std::iter::once(&self.strategy).chain(self.fallback.iter())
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
        Self {
            enabled: true,
            ports: PortSet::single(443),
            action: QuicAction::Block,
            strategy: "fake(repeat=6)".into(),
        }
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
        Self {
            enabled: false,
            discord: true,
            stun: true,
            ports: PortSet::from_ranges([(19294, 19344), (50000, 65535)]),
            strategy: "fake(repeat=6, ttl=auto)".into(),
        }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_v6: Option<SocketAddr>,
    /// Only redirect queries for targeted hosts (otherwise all queries).
    pub only_targets: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Off,
            upstream: SocketAddr::from(([77, 88, 8, 8], 1253)),
            upstream_v6: None,
            only_targets: true,
        }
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
        Self {
            enabled: true,
            learn: true,
            fail_threshold: 2,
            window: 120,
            reset_is_failure: true,
            retransmit_is_failure: true,
        }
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
            processes: builtin::ANTICHEAT_PROCESSES
                .iter()
                .map(|s| s.to_string())
                .collect(),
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
    #[serde(skip_serializing_if = "toml::Table::is_empty")]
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
        Self {
            workers: 2,
            queue_length: 8192,
            queue_time: 2000,
            fallback_ttl: 5,
            max_flows: 65536,
            priority: 0,
        }
    }
}

/// Global settings stored in `<root>/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeneralConfig {
    /// Profile used by `fastdpi run/start/on` when none is given.
    pub default_profile: String,
    /// Global toggle hotkey such as `ctrl+alt+f12` (interactive daemon only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hotkey: Option<String>,
    /// tracing filter, e.g. `info` or `fastdpi_engine=debug`.
    pub log_level: String,
    /// Write a rotating log file under `<root>/logs`.
    pub log_to_file: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            default_profile: "default".into(),
            hotkey: None,
            log_level: "info".into(),
            log_to_file: true,
        }
    }
}

/// Header written at the top of `config.toml`.
const GENERAL_HEADER: &str = "# fastdpi global settings (written by fastdpi).\n\
# default-profile = profile used when none is given; log-level = tracing filter.\n\n";

impl GeneralConfig {
    /// Loads `path`, returning defaults when the file does not exist.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ConfigError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let config: Self = toml::from_str(&text)
            .map_err(|e| ConfigError::parse(&path.display().to_string(), &e))?;
        config.check()?;
        Ok(config)
    }

    /// Writes `path` atomically (temp file + rename), creating parent
    /// directories as needed.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.check()?;
        let body = toml::to_string_pretty(self)
            .map_err(|e| ConfigError::invalid("config", e.to_string()))?;
        fsutil::write_atomic(path, &format!("{GENERAL_HEADER}{body}"))
    }

    /// Value checks shared by load and save.
    fn check(&self) -> Result<(), ConfigError> {
        if !is_valid_name(&self.default_profile) {
            return Err(ConfigError::invalid(
                "default-profile",
                format!(
                    "'{}' is not a valid profile name (use letters, digits, '-' and '_')",
                    self.default_profile
                ),
            ));
        }
        if self.log_level.trim().is_empty() {
            return Err(ConfigError::invalid(
                "log-level",
                "must not be empty (e.g. \"info\")",
            ));
        }
        if self.hotkey.as_deref().is_some_and(|h| h.trim().is_empty()) {
            return Err(ConfigError::invalid(
                "hotkey",
                "must not be empty; remove the key to disable the hotkey",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

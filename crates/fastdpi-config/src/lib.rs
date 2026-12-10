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
//! `[[rules]]` give groups of hosts their own strategy chains (zapret's
//! `--new` profiles): the first rule whose lists match a connection decides
//! its strategies, every other host uses the profile-level `tls`, `http`
//! and `quic` sections. See [`HostRule`].

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

pub mod builtin;
mod doh;
mod fsutil;
mod general;
pub mod iprange;
mod merge;
pub mod paths;
pub mod ports;
pub mod store;
mod template;
mod validate;

pub use doh::{DohServer, MAX_DOH_ADDRS, MAX_DOH_ADDRS_PER_SERVER, MAX_DOH_SERVERS};
pub use general::{DEFAULT_PROFILE, DEFAULT_PROFILE_KEY, GeneralConfig, LAST_PROFILE_KEY, NextProfile};
pub use iprange::IpRange;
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
    #[error("invalid profile name '{0}' ({NAME_RULE})")]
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
    /// Host groups with their own strategies, checked in order before the
    /// profile-level `tls`, `http` and `quic` sections.
    pub rules: Vec<HostRule>,
    pub voice: VoiceRule,
    pub dns: DnsConfig,
    pub auto: AutoConfig,
    pub anticheat: AntiCheatConfig,
    pub plugins: PluginsConfig,
    pub advanced: Advanced,
}

impl Default for Profile {
    /// Identical to the built-in `default` profile.
    ///
    /// Built in code rather than by parsing `profiles/default.toml`: serde
    /// calls `Profile::default()` to fill missing keys, so parsing here would
    /// recurse. A test keeps the two in sync.
    fn default() -> Self {
        Self {
            name: "default".into(),
            description: "Balanced: all apps, curated lists plus automatic detection of blocked sites".into(),
            extends: None,
            scope: Scope::default(),
            targets: Targets {
                lists: ["discord", "youtube", "twitter", "telegram"].map(String::from).to_vec(),
                ..Targets::default()
            },
            tls: TcpRule::default(),
            http: TcpRule {
                enabled: true,
                ports: PortSet::single(80),
                strategy: "split(host+1)".into(),
                fallback: specs(&[
                    "hostcase split(host+1)",
                    "fake(fooling=badseq) disorder(host+1)",
                    "hostmixcase hostspace fake disorder(2, midhost)",
                ]),
            },
            quic: QuicRule::default(),
            rules: Vec::new(),
            voice: VoiceRule::default(),
            dns: DnsConfig::default(),
            auto: AutoConfig::default(),
            anticheat: AntiCheatConfig::default(),
            plugins: PluginsConfig::default(),
            advanced: Advanced::default(),
        }
    }
}

fn specs(texts: &[&str]) -> Vec<StrategySpec> {
    texts.iter().map(|&t| StrategySpec::from(t)).collect()
}

impl Profile {
    /// Semantic validation: every strategy parses, ports are non-empty when
    /// the rule is enabled, app names look like executables, DNS upstream is
    /// set when mode is redirect or doh, `doh` URLs parse, numbers are in
    /// range, plugin names are valid identifiers. Returns non-fatal warnings
    /// on success (e.g. `targets.all = true` combined with
    /// `scope.mode = "global"`).
    pub fn validate(&self) -> Result<Vec<String>, ConfigError> {
        validate::profile(self)
    }

    /// Whether QUIC is intercepted at all: `quic.enabled`, and the
    /// profile-level action or that of any rule blocks or desyncs it. With
    /// the profile passing QUIC, only the hosts of such rules are touched.
    pub fn intercepts_quic(&self) -> bool {
        let acts = |action: QuicAction| action != QuicAction::Pass;
        self.quic.enabled
            && (acts(self.quic.action)
                || self.rules.iter().any(|r| r.quic.as_ref().and_then(|q| q.action).is_some_and(acts)))
    }

    /// Serializes to pretty TOML (round-trips through [`parse_profile`]).
    pub fn to_toml(&self) -> String {
        // Every field is a string, number, bool, array or table, so
        // serialization cannot fail.
        toml::to_string_pretty(self).expect("profile serializes to TOML")
    }

    /// Every strategy of the profile with its field path, in escalation order
    /// per rule (`tls.strategy`, `tls.fallback[0]`, ...), then those of the
    /// host rules (`rules[1].tls.fallback[0]`, `rules[1].quic.strategy`).
    pub fn strategies(&self) -> Vec<(String, &StrategySpec)> {
        let mut out = Vec::new();
        for (rule, r) in [("tls", &self.tls), ("http", &self.http)] {
            out.push((format!("{rule}.strategy"), &r.strategy));
            out.extend(r.fallback.iter().enumerate().map(|(i, s)| (format!("{rule}.fallback[{i}]"), s)));
        }
        out.push(("quic.strategy".into(), &self.quic.strategy));
        out.push(("voice.strategy".into(), &self.voice.strategy));
        for (i, rule) in self.rules.iter().enumerate() {
            for (proto, chain) in [("tls", &rule.tls), ("http", &rule.http)] {
                if let Some(chain) = chain {
                    out.extend(chain.specs().map(|(field, spec)| (format!("rules[{i}].{proto}.{field}"), spec)));
                }
            }
            if let Some(strategy) = rule.quic.as_ref().and_then(|q| q.strategy.as_ref()) {
                out.push((format!("rules[{i}].quic.strategy"), strategy));
            }
        }
        out
    }
}

/// Parses one profile document without resolving `extends`. Every key it
/// leaves out, also inside a table it sets only in part, has the value of
/// the `default` profile (see [`from_table`]).
pub fn parse_profile(toml_text: &str, origin: &str) -> Result<Profile, ConfigError> {
    // Deserialized as written first, so that an error points into the text.
    toml::from_str::<Profile>(toml_text).map_err(|e| parse_error(origin, e))?;
    let table: toml::Table = toml::from_str(toml_text).map_err(|e| parse_error(origin, e))?;
    from_table(table, origin)
}

/// Deserializes a profile's TOML table merged onto the `default` profile,
/// the way `extends` merges a profile onto its base.
///
/// serde's defaults alone are not enough: a table such as `[http]` that is
/// present but partial is filled from its type's `Default`, which for
/// [`TcpRule`] are the TLS defaults. `[http] strategy = "split(2)"` would
/// then move HTTP to port 443.
pub(crate) fn from_table(table: toml::Table, origin: &str) -> Result<Profile, ConfigError> {
    // Plain strings, numbers, booleans, arrays and tables: cannot fail.
    let mut full = toml::Table::try_from(Profile::default()).expect("the default profile serializes to TOML");
    merge::merge(&mut full, table);
    full.try_into().map_err(|e: toml::de::Error| parse_error(origin, e))
}

/// One-line error text: toml's messages include a multi-line source excerpt
/// that does not fit log lines or `fastdpi profile list`.
pub(crate) fn parse_error(origin: &str, e: toml::de::Error) -> ConfigError {
    let message = match e.span() {
        Some(span) => format!("{} (at byte {})", e.message(), span.start),
        None => e.message().to_string(),
    };
    ConfigError::Parse { origin: origin.to_string(), message }
}

/// What [`is_valid_name`] accepts, for messages.
pub const NAME_RULE: &str = "use letters, digits, '-' and '_', and not a Windows device name such as CON or NUL";

/// Returns true for names made of ASCII letters, digits, '-' and '_'
/// (1..=64) that Windows does not reserve for a device
/// ([`is_reserved_device_name`]): profile, plugin and list names become
/// file names (`<name>.toml`, `<name>.lua`, `<name>.txt`).
pub fn is_valid_name(name: &str) -> bool {
    is_valid_label(name) && !is_reserved_device_name(name)
}

/// [`is_valid_name`] without the device-name rule, for names that never
/// become file names (`[[rules]]` names).
pub(crate) fn is_valid_label(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Why a list reference of a profile (`targets.lists`, `ip-lists` and those
/// of `[[rules]]`: a built-in name, a file in `lists\`, or an absolute
/// path) cannot be used, if it cannot. The engine reads these files with
/// administrator rights, as SYSTEM for the service, so a reference must
/// not lead it to the network or to a device:
///
/// * no network (UNC) or device path (`\\server\share\x.txt`,
///   `\\?\...`, `\\.\...`, `\??\...`): opening one would hand the
///   machine's or the administrator's credentials to that server (NTLM);
/// * on Windows an absolute path is a full drive path (`C:\...`), never
///   relative to a drive's current folder (`C:x.txt`) or to the current
///   drive (`\x.txt`);
/// * no `..` (a name in `lists\` stays there), no `:` beyond the drive
///   (alternate data streams), no device name ([`is_reserved_device_name`])
///   and no control characters.
///
/// Whether an absolute path is on a local drive, and who may change it, is
/// checked when the engine reads it.
pub fn check_list_reference(reference: &str) -> Result<(), String> {
    if reference.chars().any(char::is_control) {
        return Err("control characters are not allowed".into());
    }
    let text = reference.replace('/', "\\");
    if text.starts_with("\\\\") || text.starts_with("\\??\\") {
        return Err("network (UNC) and device paths are not allowed; keep the list in the lists folder or on a \
                    local drive"
            .into());
    }
    let bytes = text.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let rest = if drive {
        if bytes.get(2) != Some(&b'\\') {
            return Err(format!("write the full path ({}:\\...)", char::from(bytes[0])));
        }
        &text[3..]
    } else if let Some(rest) = text.strip_prefix('\\') {
        if cfg!(windows) {
            return Err("write the full path with its drive (C:\\...)".into());
        }
        rest
    } else {
        &text[..]
    };
    if rest.contains(':') {
        return Err("':' is only allowed after a drive letter".into());
    }
    for part in rest.split('\\') {
        if part == ".." {
            return Err("'..' is not allowed; name a file in the lists folder or give its full path".into());
        }
        if is_reserved_device_name(part) {
            return Err(format!("'{part}' is a Windows device name, not a file"));
        }
    }
    Ok(())
}

/// True for a file name that Windows may take for a device instead of a
/// file: `CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9` (and the
/// superscript `COM¹` and so on), `CONIN$` and `CONOUT$`, in any case,
/// also with an extension (`nul.toml`) or trailing spaces before it, which
/// older Windows versions treat the same way. Opening such a name reaches
/// the device (`NUL` reads as empty, `COM1` a serial port), not a file in
/// the folder.
pub fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&upper.as_str()) {
        return true;
    }
    let mut chars = upper.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let rest: Vec<char> = chars.collect();
    (prefix == "COM" || prefix == "LPT")
        && matches!(rest.as_slice(), [digit] if digit.is_ascii_digit() || matches!(digit, '¹' | '²' | '³'))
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
    /// `all` with the global scope is meant to change every connection of
    /// every application: no warning about it. The built-in profiles that
    /// target everything (`universal`, `aggressive`) set it, so profiles
    /// extending them inherit it; a profile that sets `all` itself gets the
    /// warning until it sets this too.
    pub all_intended: bool,
    /// Built-in list names (`discord`) or paths to list files (absolute, or
    /// relative to `<root>/lists`).
    pub lists: Vec<String>,
    /// Inline patterns (hostlist syntax).
    pub domains: Vec<String>,
    /// Patterns that are never touched.
    pub exclude: Vec<String>,
    /// Destination addresses ([`IpRange`] syntax: `203.0.113.7`,
    /// `203.0.113.0/24`, `2001:db8::/32`, `first-last`) targeted when the
    /// connection has no usable host name (no SNI, an ECH outer name, a
    /// bare IP) or its name matches no list. `exclude` still wins over them.
    pub ips: Vec<String>,
    /// Files of such addresses, one per line (absolute, or relative to
    /// `<root>/lists`, `.txt` added when there is no extension).
    pub ip_lists: Vec<String>,
    /// Automatically add hosts that look blocked (smart mode).
    pub auto_hostlist: bool,
}

impl Default for Targets {
    /// `all=false, lists=["discord"], auto-hostlist=true`, no IP targets
    fn default() -> Self {
        Self {
            all: false,
            all_intended: false,
            lists: vec!["discord".into()],
            domains: vec![],
            exclude: vec![],
            ips: vec![],
            ip_lists: vec![],
            auto_hostlist: true,
        }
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
        Self {
            enabled: true,
            ports: PortSet::single(443),
            strategy: "fake(ttl=auto) disorder(2)".into(),
            fallback: specs(&[
                "fake(fooling=badseq|badsum) disorder(2)",
                "fake(fooling=badseq, repeat=3) disorder(1, midsni)",
                "fakeddisorder(sni+1, fooling=badseq)",
                "fake(fooling=badseq|md5sig, repeat=6) fakedsplit(1, midsni, fooling=badseq)",
                "fake(fooling=badseq, tlsmod=rnd|dupsid|padencap) split(1) seqovl(681)",
            ]),
        }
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

/// A group of hosts with its own strategies (zapret's `--new` profiles):
///
/// ```toml
/// [[rules]]
/// name = "discord"
/// lists = ["discord"]
/// tls.strategy = "fake(fooling=badseq) disorder(1, midsld)"
/// tls.fallback = ["fakeddisorder(sni+1, fooling=badseq)"]
/// quic.action = "block"
/// ```
///
/// Rules are checked in order, first by host name (`lists`, `domains`),
/// then, for connections whose name no rule matches or that have none, by
/// destination address (`ips`, `ip-lists`). The first match wins; a host in
/// the rule's `exclude` skips it. A host that matches a rule is targeted
/// even when the profile-level `targets` do not list it, and the
/// profile-level `targets.exclude` still wins over every rule.
///
/// What a rule leaves out comes from the profile level: a rule without
/// `http` uses the profile's `http` chain for its hosts. Whether a protocol
/// is handled at all (`enabled`) and on which `ports` stays profile-level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HostRule {
    /// Label in logs and in what auto mode learns (`discord.com#discord`).
    /// Optional; an unnamed rule is known by its position (`rules[0]`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Built-in list names or list files, as in `targets.lists`.
    pub lists: Vec<String>,
    /// Inline host patterns.
    pub domains: Vec<String>,
    /// Host patterns that skip this rule (later rules may still match).
    pub exclude: Vec<String>,
    /// Destination addresses ([`IpRange`] syntax), for connections whose
    /// name no rule matches or that have none.
    pub ips: Vec<String>,
    /// Files of such addresses, as in `targets.ip-lists`.
    pub ip_lists: Vec<String>,
    /// TLS chain for these hosts; the profile-level one when unset.
    pub tls: Option<StrategyChain>,
    /// HTTP chain for these hosts; the profile-level one when unset.
    pub http: Option<StrategyChain>,
    /// QUIC handling for these hosts; the profile-level one when unset.
    pub quic: Option<RuleQuic>,
}

impl HostRule {
    /// How the rule is named in logs and learned state: `name`, or
    /// `rules[<index>]` for an unnamed rule.
    pub fn label(&self, index: usize) -> String {
        if self.name.is_empty() { format!("rules[{index}]") } else { self.name.clone() }
    }

    /// True when the rule names no host or address at all.
    pub fn is_empty(&self) -> bool {
        self.lists.is_empty() && self.domains.is_empty() && self.ips.is_empty() && self.ip_lists.is_empty()
    }
}

/// A primary strategy and its escalation chain, as in [`TcpRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct StrategyChain {
    /// Primary strategy (escalation level 0); required.
    pub strategy: StrategySpec,
    /// Escalation chain used by auto mode when the primary fails.
    pub fallback: Vec<StrategySpec>,
}

impl StrategyChain {
    /// `("strategy", ..)`, `("fallback[0]", ..)`, ... in escalation order.
    pub fn specs(&self) -> impl Iterator<Item = (String, &StrategySpec)> {
        std::iter::once(("strategy".to_string(), &self.strategy))
            .chain(self.fallback.iter().enumerate().map(|(i, s)| (format!("fallback[{i}]"), s)))
    }
}

/// QUIC settings of a [`HostRule`]; unset keys come from the profile's
/// `quic` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct RuleQuic {
    pub action: Option<QuicAction>,
    /// Used with action `desync`.
    pub strategy: Option<StrategySpec>,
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
    /// Answer plain DNS queries (UDP/53) with what a DNS-over-HTTPS
    /// resolver of `doh` says; while none answers, queries are redirected
    /// as in `redirect` mode.
    Doh,
}

/// Where doh mode sends the queries no DoH server answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DohFallback {
    /// Redirected to `upstream` (`upstream-v6`) as in redirect mode, then,
    /// while that does not answer, to the server the system asked: plain
    /// DNS to a third party, but past a resolver that hijacks answers.
    #[default]
    Upstream,
    /// Unchanged to the server the system asked: no plain DNS to a third
    /// party, nor test queries to `upstream`.
    System,
}

/// Which queries to a resolver at a private address (RFC 1918, unique-local
/// or link-local) the redirect takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PrivateResolvers {
    /// Only those to the gateway of the interface the query leaves through
    /// (a default route's next hop, or an IPv6 link-local router of an
    /// interface with a default route): a home router, which passes them on
    /// to the ISP's resolver.
    /// Any other private resolver (a company DNS server, Pi-hole) answers
    /// names of its own and keeps its queries.
    #[default]
    Gateway,
    /// All of them.
    All,
    /// None of them.
    #[serde(rename = "none")]
    Never,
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
    /// Name suffixes whose queries always go to the server the system
    /// asked, on top of the built-in local and special-use names
    /// (`corp.example.com` covers the name and every name under it).
    pub exclude_suffixes: Vec<String>,
    /// Resolvers whose queries are never redirected: addresses, CIDR blocks
    /// or ranges, as in `targets.ips` (a company or VPN resolver).
    pub exclude_servers: Vec<String>,
    /// Leave queries sent through a VPN or tunnel adapter to the tunnel's
    /// resolver.
    pub exclude_tunnels: bool,
    /// Which queries to resolvers at private addresses are redirected.
    pub private_resolvers: PrivateResolvers,
    /// DNS-over-HTTPS resolvers of `mode = "doh"`, in the order they are
    /// tried (see [`DohServer`] for the syntax).
    pub doh: Vec<String>,
    /// Where doh mode sends the queries no DoH server answers.
    pub doh_fallback: DohFallback,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Off,
            upstream: "77.88.8.8:1253".parse().unwrap(),
            upstream_v6: None,
            only_targets: true,
            exclude_suffixes: vec![],
            exclude_servers: vec![],
            exclude_tunnels: true,
            private_resolvers: PrivateResolvers::Gateway,
            doh: vec!["https://1.1.1.1/dns-query".into(), "https://8.8.8.8/dns-query".into()],
            doh_fallback: DohFallback::Upstream,
        }
    }
}

impl DnsConfig {
    /// `exclude-suffixes` as the redirect matches them: lowercase, without
    /// leading or trailing dots. Entries that do not validate are left out.
    pub fn suffixes(&self) -> Vec<String> {
        self.exclude_suffixes.iter().filter_map(|entry| dns_suffix(entry).ok()).collect()
    }

    /// `exclude-servers` as address ranges. Entries that do not validate
    /// are left out.
    pub fn servers(&self) -> Vec<IpRange> {
        self.exclude_servers.iter().filter_map(|entry| entry.parse().ok()).collect()
    }

    /// `doh` as servers. Entries that do not validate are left out.
    pub fn doh_servers(&self) -> Vec<DohServer> {
        self.doh.iter().filter_map(|entry| entry.parse().ok()).collect()
    }
}

/// An `exclude-suffixes` entry as a lowercase name suffix: `corp.example`,
/// `.corp.example` and `corp.example.` are the same suffix.
pub(crate) fn dns_suffix(entry: &str) -> Result<String, String> {
    let entry = entry.trim();
    if entry.contains('*') {
        return Err(format!("'{entry}': write the suffix without '*'; it covers every name under it"));
    }
    if !entry.is_ascii() {
        return Err(format!("'{entry}': write an internationalized name in its xn-- form"));
    }
    let suffix = entry.strip_prefix('.').unwrap_or(entry);
    let suffix = suffix.strip_suffix('.').unwrap_or(suffix).to_ascii_lowercase();
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if suffix.len() > 253 || !suffix.split('.').all(label_ok) {
        return Err(format!("'{entry}' is not a domain name suffix such as \"corp.example.com\""));
    }
    Ok(suffix)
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
    /// Seconds a host stays on a level before it can move up again (0 = no
    /// minimum). Failures in that time count towards `fail-threshold`, but
    /// only a failure after it moves the host on, so a burst of parallel
    /// connections cannot climb the chain at once. Doubles each time the
    /// whole chain failed and the host started over (up to 16 times).
    pub dwell: u64,
    /// A RST shortly after our ClientHello counts as a failure.
    pub reset_is_failure: bool,
    /// A ClientHello (or request) retransmitted twice counts as a failure;
    /// once is packet loss more often than censorship.
    pub retransmit_is_failure: bool,
    /// Seconds a host must go without failures, while collecting at least
    /// `decay-successes` successes, before its learned level drops by one
    /// (0 = levels never drop). A failure at the lower level returns to the
    /// previous one at once, and doubles the next wait (up to 16 times).
    pub decay_after: u64,
    /// Successes needed during `decay-after` before a level drops.
    pub decay_successes: u32,
    /// Seconds without failures after which an auto-listed host leaves the
    /// automatic list (0 = never). Until another such period has passed, a
    /// single failure lists it again.
    pub hostlist_expire: u64,
    /// Seconds after which a learned host that was neither reached nor
    /// failed is forgotten (0 = never).
    pub forget_after: u64,
    /// Bytes a desynced TLS connection must receive from the server, counted
    /// from its ServerHello, before it counts as a success (0 = the
    /// ServerHello alone is enough). Some DPI lets the handshake through and
    /// freezes the connection after about 16 KB (Russia's TSPU), so a
    /// ServerHello proves little; set this above what such DPI lets through.
    /// A connection stuck below it while still open counts as a failure
    /// ("stalled"); one the server closes below it counts neither way.
    pub success_bytes: u32,
}

impl Default for AutoConfig {
    /// A host stays at least 5 seconds on a level (as long as a handshake
    /// cut off mid-flight takes to fail), levels decay after a day of successes without
    /// failures, auto-listed hosts expire after 30 days without failures,
    /// entries unseen for 90 days are forgotten.
    fn default() -> Self {
        Self {
            enabled: true,
            learn: true,
            fail_threshold: 2,
            window: 120,
            dwell: 5,
            reset_is_failure: true,
            retransmit_is_failure: true,
            decay_after: 86_400,
            decay_successes: 3,
            hostlist_expire: 2_592_000,
            forget_after: 7_776_000,
            success_bytes: 32_768,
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
    /// Executable names that trigger the pause (case-insensitive, trailing
    /// `*` = prefix). An entry that is exactly a built-in anti-cheat service
    /// name ([`builtin::AntiCheatKind::Service`]) only counts for a process
    /// that runs elevated or as a service account, or whose image only
    /// administrators can change; every other entry, built-in game
    /// executables included, matches by name alone.
    pub processes: Vec<String>,
    /// Seconds to wait after the last trigger process exits before resuming.
    pub resume_delay: u64,
}

impl Default for AntiCheatConfig {
    /// mode pause, unload-driver true, resume-delay 10, processes = the
    /// known kernel anti-cheat user-mode components and protected games
    /// (EasyAntiCheat*, BEService*, VALORANT, FACEIT, EAAntiCheat*, ...), see
    /// [`builtin::ANTICHEAT_ENTRIES`].
    fn default() -> Self {
        Self {
            mode: AntiCheatMode::Pause,
            unload_driver: true,
            processes: builtin::anticheat_processes().map(str::to_string).collect(),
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
    /// GoodbyeDPI `-p`: drop the TCP resets and HTTP 302 redirects that a
    /// passive DPI box injects (recognised by the IP ID 0..=15 it stamps on
    /// them), so the real server's answer gets through. Legitimate resets
    /// that happen to carry such an ID are dropped too, so it is opt-in.
    pub drop_passive_dpi: bool,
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
            drop_passive_dpi: false,
        }
    }
}

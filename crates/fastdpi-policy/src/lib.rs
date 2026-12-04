//! The decision layer of fastdpi ("the brain"). Pure Rust, platform
//! independent and fully unit-testable: it never touches the network.
//!
//! For every first-flight packet the engine intercepts, [`Policy::decide`]
//! answers *pass*, *drop* or *desync with strategy S*. It considers:
//!
//! 1. **Scope** – which process sent it (`scope.mode`, `apps`,
//!    `exclude-apps`, or a PID restriction used by the tuner).
//! 2. **Targets** – is the hostname (SNI / Host / QUIC SNI) in the target
//!    lists, `all = true`, or auto-listed by the smart mode?
//! 3. **Escalation level** – auto mode keeps a per-host level into the rule's
//!    chain `[strategy, fallback...]`, learned from feedback.
//!
//! Feedback arrives through [`Policy::on_signal`] (ServerHello = success; RST
//! before ServerHello or retransmitted ClientHello = failure) and
//! [`Policy::tick`] (no answer within the timeout = failure). After
//! `auto.fail-threshold` failures within `auto.window` the host moves one
//! level up the chain. A non-targeted host that fails while
//! `targets.auto-hostlist` is on becomes *auto-listed* at level 0. Successes
//! reset the failure counter. Learned state persists in a [`LearnedStore`].
//!
//! Thread-safety: `Policy` is `Send + Sync`; `decide`/`on_signal` are called
//! concurrently from several engine threads. The compiled profile is swapped
//! atomically (`arc-swap`), mutable state lives behind short `parking_lot`
//! locks.
//!
//! # Details
//!
//! * Auto-listing uses the same `auto.fail-threshold` / `auto.window` as
//!   escalation: a non-targeted host is auto-listed once it failed that
//!   many times within the window. It works whenever
//!   `targets.auto-hostlist` is on, even with `auto.enabled = false`, and
//!   auto-listed hosts count as targeted only while it stays on.
//! * A failure counts towards escalation only when the failing attempt used
//!   the host's *current* level; late feedback about an older level (another
//!   flow escalated meanwhile, or the host was forgotten) is reported as a
//!   failure but does not escalate again.
//! * Outcomes concluded inside [`Policy::decide`] (a retransmission that
//!   failed, escalated or auto-listed a host) are queued and returned by the
//!   next [`Policy::tick`].
//! * Successful connections to non-targeted (observed) hosts produce no
//!   outcome; they only clear that host's observed failures. Success of a
//!   targeted host updates an existing learned entry but does not create one
//!   (level 0 with no history needs no entry).
//! * Under [`Policy::set_override`] flows are not tracked, so tuning never
//!   changes learned state.

use arc_swap::{ArcSwap, ArcSwapOption};
use fastdpi_config::{
    DnsMode, Paths, Profile, QuicAction, ScopeMode, StrategySpec, Targets, TcpRule,
};
use fastdpi_desync::{Strategy, StrategyError};
use fastdpi_hostlist::{HostFilter, HostList, HostListError};
use fastdpi_packet::FlowKey;
use fastdpi_proto::{L7, Protocol};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod apps;
pub mod filter;
mod flows;
mod hops;
pub mod learned;
#[cfg(test)]
mod tests;

pub use filter::KernelFilters;
pub use learned::{LearnedEntry, LearnedStore};

use apps::AppMatcher;
use flows::{FlowState, FlowTable, FlowTrack};
use hops::HopCache;
use learned::normalize_key;

/// Errors from compiling a profile or persisting state.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("{field}: invalid strategy '{text}': {source}")]
    Strategy {
        field: String,
        text: String,
        source: fastdpi_desync::StrategyError,
    },
    #[error("host list '{name}': {message}")]
    HostList { name: String, message: String },
    #[error("invalid profile: {0}")]
    Invalid(String),
    #[error("state file {path}: {message}")]
    State { path: PathBuf, message: String },
}

/// A strategy chain for one protocol rule: `chain[0]` is the primary
/// strategy, the rest are fallbacks in escalation order.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub enabled: bool,
    pub ports: fastdpi_config::PortSet,
    pub chain: Vec<Arc<Strategy>>,
}

/// A profile compiled for fast decisions: host lists loaded, strategies
/// parsed, app names normalized.
#[derive(Debug)]
pub struct CompiledProfile {
    pub profile: Profile,
    pub hosts: fastdpi_hostlist::HostFilter,
    pub tls: CompiledRule,
    pub http: CompiledRule,
    /// QUIC strategy (only meaningful when action = desync).
    pub quic_strategy: Arc<Strategy>,
    pub voice_strategy: Arc<Strategy>,
    /// `scope.apps`, normalized.
    apps: AppMatcher,
    /// `scope.exclude-apps`, normalized.
    exclude_apps: AppMatcher,
    /// Source text of every `tls` chain entry (for outcomes and logs).
    tls_labels: Vec<Arc<str>>,
    /// Source text of every `http` chain entry.
    http_labels: Vec<Arc<str>>,
}

/// Strategy parser used by [`CompiledProfile::compile_with`].
pub(crate) type ParseFn<'a> = &'a dyn Fn(&str) -> Result<Strategy, StrategyError>;

impl CompiledProfile {
    /// Compiles `profile`: loads `targets.lists` (built-in names via
    /// fastdpi-hostlist, otherwise files via `paths.resolve_list`), inline
    /// `domains` and `exclude`; parses every strategy (errors name the field,
    /// e.g. `tls.fallback[1]`).
    pub fn compile(profile: &Profile, paths: &Paths) -> Result<CompiledProfile, PolicyError> {
        Self::compile_with(profile, paths, &|text: &str| text.parse::<Strategy>())
    }

    /// [`CompiledProfile::compile`] with an injectable strategy parser.
    pub(crate) fn compile_with(
        profile: &Profile,
        paths: &Paths,
        parse: ParseFn<'_>,
    ) -> Result<CompiledProfile, PolicyError> {
        let hosts = compile_hosts(&profile.targets, paths)?;
        let (tls, tls_labels) = compile_rule("tls", &profile.tls, parse)?;
        let (http, http_labels) = compile_rule("http", &profile.http, parse)?;
        let quic_strategy = Arc::new(parse_field("quic.strategy", &profile.quic.strategy, parse)?);
        let voice_strategy = Arc::new(parse_field(
            "voice.strategy",
            &profile.voice.strategy,
            parse,
        )?);
        Ok(CompiledProfile {
            profile: profile.clone(),
            hosts,
            tls,
            http,
            quic_strategy,
            voice_strategy,
            apps: AppMatcher::new(&profile.scope.apps),
            exclude_apps: AppMatcher::new(&profile.scope.exclude_apps),
            tls_labels,
            http_labels,
        })
    }

    pub fn name(&self) -> &str {
        &self.profile.name
    }

    /// WinDivert filters required by this profile (see [`filter`]).
    pub fn filters(&self) -> KernelFilters {
        filter::build(self)
    }

    /// True when decisions depend on the sending process (apps scope or
    /// exclude-apps non-empty) and the engine must track socket owners.
    pub fn needs_process_info(&self) -> bool {
        self.profile.scope.mode == ScopeMode::Apps || !self.profile.scope.exclude_apps.is_empty()
    }

    /// Case-insensitive match of an exe name against scope rules.
    ///
    /// `exclude-apps` always wins; in `apps` mode the name must match `apps`
    /// (an unknown sender is out of scope); in `global` mode everything else
    /// is in scope. A full path is reduced to its file name.
    pub fn app_in_scope(&self, app: Option<&str>) -> bool {
        if app.is_some_and(|a| self.exclude_apps.matches(a)) {
            return false;
        }
        match self.profile.scope.mode {
            ScopeMode::Global => true,
            ScopeMode::Apps => app.is_some_and(|a| self.apps.matches(a)),
        }
    }

    /// Source text of the strategy at `level` of the TLS or HTTP chain
    /// (clamped to the last level). `None` for other protocols.
    pub fn strategy_label(&self, protocol: Protocol, level: usize) -> Option<&str> {
        let labels = match protocol {
            Protocol::Tls => &self.tls_labels,
            Protocol::Http => &self.http_labels,
            _ => return None,
        };
        labels.get(level).or_else(|| labels.last()).map(|s| &**s)
    }

    /// The TCP rule for `protocol` (HTTP for anything but TLS).
    fn rule(&self, protocol: Protocol) -> &CompiledRule {
        match protocol {
            Protocol::Tls => &self.tls,
            _ => &self.http,
        }
    }

    /// Is `host` (normalized) targeted by the lists or `all`, minus exclude?
    fn listed(&self, host: &str) -> bool {
        self.hosts.all || self.hosts.include.matches(host)
    }
}

fn parse_field(
    field: &str,
    spec: &StrategySpec,
    parse: ParseFn<'_>,
) -> Result<Strategy, PolicyError> {
    parse(spec.as_str()).map_err(|source| PolicyError::Strategy {
        field: field.to_owned(),
        text: spec.as_str().to_owned(),
        source,
    })
}

fn compile_rule(
    section: &str,
    rule: &TcpRule,
    parse: ParseFn<'_>,
) -> Result<(CompiledRule, Vec<Arc<str>>), PolicyError> {
    let mut chain = Vec::with_capacity(1 + rule.fallback.len());
    let mut labels = Vec::with_capacity(1 + rule.fallback.len());
    for (i, spec) in rule.chain().enumerate() {
        let field = if i == 0 {
            format!("{section}.strategy")
        } else {
            format!("{section}.fallback[{}]", i - 1)
        };
        chain.push(Arc::new(parse_field(&field, spec, parse)?));
        labels.push(Arc::from(spec.as_str().trim()));
    }
    let compiled = CompiledRule {
        enabled: rule.enabled,
        ports: rule.ports.clone(),
        chain,
    };
    Ok((compiled, labels))
}

fn compile_hosts(targets: &Targets, paths: &Paths) -> Result<HostFilter, PolicyError> {
    let mut include = HostList::new();
    for name in &targets.lists {
        let reference = name.trim();
        if reference.is_empty() {
            return Err(PolicyError::HostList {
                name: name.clone(),
                message: "empty list name".into(),
            });
        }
        let stats = if fastdpi_hostlist::builtin::get(reference).is_some() {
            include.load_builtin(reference)
        } else {
            include.load_file(&paths.resolve_list(reference))
        }
        .map_err(|e| list_error(name, reference, paths, e))?;
        if stats.rejected > 0 {
            tracing::warn!(list = %name, rejected = stats.rejected, "host list contains invalid lines (skipped)");
        }
    }
    add_inline(&mut include, &targets.domains, "targets.domains")?;
    let mut exclude = HostList::new();
    add_inline(&mut exclude, &targets.exclude, "targets.exclude")?;
    Ok(HostFilter {
        all: targets.all,
        include,
        exclude,
    })
}

fn list_error(name: &str, reference: &str, paths: &Paths, e: HostListError) -> PolicyError {
    let message = match e {
        HostListError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            let builtins: Vec<&str> = fastdpi_hostlist::builtin::all()
                .iter()
                .map(|l| l.name)
                .collect();
            format!(
                "not a built-in list and file {} does not exist (built-in lists: {})",
                paths.resolve_list(reference).display(),
                builtins.join(", ")
            )
        }
        other => other.to_string(),
    };
    PolicyError::HostList {
        name: name.to_owned(),
        message,
    }
}

fn add_inline(list: &mut HostList, patterns: &[String], field: &str) -> Result<(), PolicyError> {
    for (i, pattern) in patterns.iter().enumerate() {
        let p = pattern.trim();
        if !list.insert(p) && !list.contains(p) {
            return Err(PolicyError::Invalid(format!(
                "{field}[{i}]: invalid host pattern '{pattern}'"
            )));
        }
    }
    Ok(())
}

/// Packet metadata supplied by the engine.
#[derive(Debug, Clone, Copy)]
pub struct PacketMeta<'a> {
    pub flow: FlowKey,
    /// TCP sequence number (for retransmission detection).
    pub tcp_seq: Option<u32>,
    pub pid: Option<u32>,
    /// Executable file name of the sending process, when known.
    pub app: Option<&'a str>,
    pub now: Instant,
}

/// Why a packet is passed untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PassReason {
    /// Sender not in scope.
    OutOfScope,
    /// Host matched an exclude rule.
    Excluded,
    /// Host not targeted (and not auto-listed).
    NotTargeted,
    /// Not targeted, but tracked so auto-hostlist can learn from failures.
    Observing,
    /// No hostname could be extracted and targets are not `all`.
    NoHost,
    /// Protocol rule disabled or port not covered.
    RuleDisabled,
    /// Strategy is a no-op.
    Noop,
}

/// Result of [`Policy::decide`].
#[derive(Debug, Clone)]
pub enum Decision {
    Pass(PassReason),
    Drop {
        host: Option<Arc<str>>,
    },
    Desync {
        strategy: Arc<Strategy>,
        level: usize,
        host: Option<Arc<str>>,
    },
}

/// Feedback about a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// TLS ServerHello received from the remote: handshake progressed.
    ServerHello,
    /// TCP RST received from the remote.
    Reset,
    /// HTTP response head received (status, Location).
    HttpResponse {
        status: u16,
        location: Option<String>,
    },
    /// Flow closed / forgotten.
    Closed,
}

/// What a signal or tick concluded (for events, stats and plugins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub host: String,
    pub app: Option<String>,
    /// Strategy that was active (None when the flow was only observed).
    pub strategy: Option<String>,
    pub level: Option<usize>,
    pub kind: OutcomeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum OutcomeKind {
    Success,
    Failure {
        reason: String,
    },
    /// Host moved from level `from` to level `to`.
    Escalated {
        from: usize,
        to: usize,
    },
    /// Host added to the automatic host list.
    AutoListed,
}

/// Counters exposed by the policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStats {
    pub tracked_flows: usize,
    pub learned_hosts: usize,
    pub auto_listed: usize,
    pub successes: u64,
    pub failures: u64,
    pub escalations: u64,
}

/// Tunables that are not part of the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyOptions {
    /// No ServerHello/RST within this time after the last ClientHello → failure.
    pub handshake_timeout: Duration,
    /// Tracked flows are forgotten after this idle time.
    pub flow_ttl: Duration,
    /// Max tracked flows (oldest evicted).
    pub max_flows: usize,
}

impl Default for PolicyOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            flow_ttl: Duration::from_secs(60),
            max_flows: 65536,
        }
    }
}

/// Failure reasons reported in [`OutcomeKind::Failure`].
pub mod reason {
    /// The same ClientHello / request was sent again (no answer).
    pub const RETRANSMIT: &str = "retransmit";
    /// TCP RST before the handshake progressed.
    pub const RESET: &str = "reset";
    /// No answer within the handshake timeout.
    pub const TIMEOUT: &str = "timeout";
    /// HTTP redirect to another site (typical block page).
    pub const REDIRECT: &str = "redirect";
    /// HTTP 403 Forbidden.
    pub const HTTP_403: &str = "http-403";
    /// HTTP 451 Unavailable For Legal Reasons.
    pub const HTTP_451: &str = "http-451";
}

/// Queue items handled per [`Policy::tick`] (per queue).
const MAX_TICK_WORK: usize = 8192;
/// Outcomes concluded inside `decide` kept until the next tick.
const MAX_PENDING_OUTCOMES: usize = 4096;
/// Non-targeted hosts whose failures are counted for auto-hostlist.
const MAX_OBSERVED_HOSTS: usize = 8192;
/// `pid_scope` value meaning "no PID restriction".
const NO_PID: u64 = u64::MAX;

/// The decision engine.
pub struct Policy {
    profile: ArcSwap<CompiledProfile>,
    override_strategy: ArcSwapOption<Strategy>,
    pid_scope: AtomicU64,
    options: PolicyOptions,
    clock: UnixClock,
    state: Mutex<State>,
    hops: Mutex<HopCache>,
    successes: AtomicU64,
    failures: AtomicU64,
    escalations: AtomicU64,
}

/// Mutable state shared by decisions and feedback (one lock).
struct State {
    flows: FlowTable,
    learned: LearnedStore,
    observed: Observations,
    pending: Vec<Outcome>,
}

impl State {
    fn push_pending(&mut self, outcomes: Vec<Outcome>) {
        if outcomes.is_empty() {
            return;
        }
        self.pending.extend(outcomes);
        if self.pending.len() > MAX_PENDING_OUTCOMES {
            let excess = self.pending.len() - MAX_PENDING_OUTCOMES;
            self.pending.drain(..excess);
        }
    }
}

/// Failure counters of non-targeted hosts (auto-hostlist candidates).
#[derive(Debug, Default)]
struct Observations {
    map: HashMap<Box<str>, ObservedHost>,
}

#[derive(Debug, Clone, Copy)]
struct ObservedHost {
    failures: u32,
    /// Unix seconds.
    last_failure: u64,
}

impl Observations {
    /// Counts a failure (resetting the count when the previous one is older
    /// than `window` seconds) and returns the failures in the window.
    fn record_failure(&mut self, host: &str, unix: u64, window: u64) -> u32 {
        if let Some(o) = self.map.get_mut(host) {
            if unix.saturating_sub(o.last_failure) > window {
                o.failures = 0;
            }
            o.failures = o.failures.saturating_add(1);
            o.last_failure = unix;
            return o.failures;
        }
        if self.map.len() >= MAX_OBSERVED_HOSTS {
            self.map
                .retain(|_, o| unix.saturating_sub(o.last_failure) <= window);
            if self.map.len() >= MAX_OBSERVED_HOSTS {
                self.map.clear();
            }
        }
        self.map.insert(
            host.into(),
            ObservedHost {
                failures: 1,
                last_failure: unix,
            },
        );
        1
    }

    fn remove(&mut self, host: &str) {
        self.map.remove(host);
    }

    fn clear(&mut self) {
        self.map.clear();
    }
}

/// Maps monotonic instants to Unix seconds, so time-based learning (the
/// failure window, persisted timestamps) follows the instants the engine
/// supplies and stays deterministic in tests.
#[derive(Debug, Clone, Copy)]
struct UnixClock {
    base: Instant,
    base_unix: u64,
}

impl UnixClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            base_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }

    fn unix(&self, at: Instant) -> u64 {
        match at.checked_duration_since(self.base) {
            Some(d) => self.base_unix.saturating_add(d.as_secs()),
            None => self
                .base_unix
                .saturating_sub(self.base.saturating_duration_since(at).as_secs()),
        }
    }
}

/// What `decide` needs to know about an already tracked flow.
struct Previous {
    /// Same protocol and TCP sequence number: a retransmission.
    same_attempt: bool,
    answered: bool,
    level: Option<usize>,
    retransmits: u32,
    sent_at: Instant,
    host: Arc<str>,
    app: Option<Arc<str>>,
}

/// Targeted by the profile: not excluded, and listed, `all`, or auto-listed
/// (while auto-hostlist is on). `host` must be normalized.
fn is_targeted(cp: &CompiledProfile, learned: &LearnedStore, host: &str) -> bool {
    !cp.hosts.exclude.matches(host)
        && (cp.listed(host)
            || (cp.profile.targets.auto_hostlist
                && learned.get(host).is_some_and(|e| e.auto_listed)))
}

/// Learned level clamped to the chain.
fn effective_level(entry: Option<&LearnedEntry>, chain_len: usize) -> usize {
    entry
        .map_or(0, |e| e.level)
        .min(chain_len.saturating_sub(1))
}

/// Desync with the strategy at `level`, or pass when it is a no-op.
fn desync(rule: &CompiledRule, level: usize, host: Option<Arc<str>>) -> Decision {
    let level = level.min(rule.chain.len().saturating_sub(1));
    match rule.chain.get(level) {
        Some(s) if !s.is_noop() => Decision::Desync {
            strategy: Arc::clone(s),
            level,
            host,
        },
        _ => Decision::Pass(PassReason::Noop),
    }
}

/// Normalized, non-empty host.
fn clean_host(host: Option<&str>) -> Option<std::borrow::Cow<'_, str>> {
    host.map(normalize_key).filter(|h| !h.is_empty())
}

impl Policy {
    pub fn new(profile: CompiledProfile, learned: LearnedStore, options: PolicyOptions) -> Policy {
        let mut learned = learned;
        learned.switch_profile(&profile.profile.name);
        Policy {
            state: Mutex::new(State {
                flows: FlowTable::new(
                    options.max_flows,
                    options.handshake_timeout,
                    options.flow_ttl,
                ),
                learned,
                observed: Observations::default(),
                pending: Vec::new(),
            }),
            profile: ArcSwap::from_pointee(profile),
            override_strategy: ArcSwapOption::empty(),
            pid_scope: AtomicU64::new(NO_PID),
            options,
            clock: UnixClock::new(),
            hops: Mutex::new(HopCache::default()),
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            escalations: AtomicU64::new(0),
        }
    }

    /// Atomically replaces the profile. Tracked flows are kept; learned
    /// state is switched to the new profile's namespace.
    pub fn swap_profile(&self, profile: CompiledProfile) {
        let mut st = self.state.lock();
        st.learned.switch_profile(&profile.profile.name);
        self.profile.store(Arc::new(profile));
    }

    pub fn profile(&self) -> Arc<CompiledProfile> {
        self.profile.load_full()
    }

    /// Tuner support: when set, every in-scope TLS/HTTP packet is desynced
    /// with this strategy regardless of targets and learning (level 0), and
    /// in-scope QUIC Initials are dropped. `None` restores normal operation.
    pub fn set_override(&self, strategy: Option<Strategy>) {
        self.override_strategy.store(strategy.map(Arc::new));
    }

    /// Tuner support: restrict the scope to a single PID (in addition to the
    /// profile scope being ignored). `None` restores the profile scope.
    pub fn set_pid_scope(&self, pid: Option<u32>) {
        self.pid_scope
            .store(pid.map_or(NO_PID, u64::from), Ordering::Release);
    }

    /// Decides what to do with an outbound first-flight packet.
    ///
    /// * TLS/HTTP: scope → rule enabled & port → host → exclude → targeted
    ///   (lists / all / auto-listed) → level (learned, auto) → Desync.
    ///   Non-targeted hosts are tracked as `Observing` when auto-hostlist is
    ///   on. A packet whose flow+seq was already seen is a retransmission:
    ///   it counts as a failure (if `retransmit-is-failure`) and, if that
    ///   escalates the host, the *new* level is used right away.
    /// * QUIC: action pass → Pass; block → Drop for targeted hosts (or all
    ///   when targets.all, also when SNI is unknown); desync → Desync.
    /// * DiscordVoice/Stun: voice rule enabled + sub-flag + port + scope →
    ///   Desync(voice strategy).
    /// * DNS/Unknown → Pass (DNS is handled via [`Policy::dns_should_redirect`]).
    ///
    /// The port checked is the remote (destination) port of `meta.flow`.
    /// DNS and unknown payloads pass with [`PassReason::RuleDisabled`].
    pub fn decide(&self, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let cp = self.profile.load();
        match l7 {
            L7::Tls(_) => self.decide_tcp(&cp, Protocol::Tls, meta, l7.host()),
            L7::Http(_) => self.decide_tcp(&cp, Protocol::Http, meta, l7.host()),
            L7::Quic(q) => self.decide_quic(&cp, meta, q.sni.as_deref()),
            L7::DiscordVoice => self.decide_voice(&cp, meta, cp.profile.voice.discord),
            L7::Stun => self.decide_voice(&cp, meta, cp.profile.voice.stun),
            L7::Dns(_) | L7::Unknown => Decision::Pass(PassReason::RuleDisabled),
        }
    }

    fn pid_scope(&self) -> Option<u64> {
        match self.pid_scope.load(Ordering::Acquire) {
            NO_PID => None,
            pid => Some(pid),
        }
    }

    fn in_scope(&self, cp: &CompiledProfile, meta: &PacketMeta<'_>) -> bool {
        match self.pid_scope() {
            Some(pid) => meta.pid.is_some_and(|p| u64::from(p) == pid),
            None => cp.app_in_scope(meta.app),
        }
    }

    fn decide_tcp(
        &self,
        cp: &CompiledProfile,
        proto: Protocol,
        meta: &PacketMeta<'_>,
        raw_host: Option<&str>,
    ) -> Decision {
        if !self.in_scope(cp, meta) {
            return Decision::Pass(PassReason::OutOfScope);
        }
        if let Some(strategy) = self.override_strategy.load_full() {
            if strategy.is_noop() {
                return Decision::Pass(PassReason::Noop);
            }
            let host = clean_host(raw_host).map(|h| Arc::from(&*h));
            return Decision::Desync {
                strategy,
                level: 0,
                host,
            };
        }
        let rule = cp.rule(proto);
        if !rule.enabled || !rule.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        let Some(host) = clean_host(raw_host) else {
            return if cp.hosts.all {
                desync(rule, 0, None)
            } else {
                Decision::Pass(PassReason::NoHost)
            };
        };
        if cp.hosts.exclude.matches(&host) {
            return Decision::Pass(PassReason::Excluded);
        }
        let listed = cp.listed(&host);
        let auto = &cp.profile.auto;
        let auto_hostlist = cp.profile.targets.auto_hostlist;
        if listed && !auto.enabled {
            return desync(rule, 0, Some(Arc::from(&*host)));
        }
        if !listed && !auto_hostlist {
            return Decision::Pass(PassReason::NotTargeted);
        }

        let now = meta.now;
        let chain_len = rule.chain.len().max(1);
        let mut guard = self.state.lock();
        let st = &mut *guard;
        // Past this point: listed (with auto on) or auto-hostlist is on.
        let targeted_now =
            |learned: &LearnedStore| listed || learned.get(&host).is_some_and(|e| e.auto_listed);
        let targeted = targeted_now(&st.learned);
        if targeted && !auto.enabled {
            drop(guard);
            return desync(rule, 0, Some(Arc::from(&*host)));
        }
        let mut level = targeted.then(|| effective_level(st.learned.get(&host), chain_len));

        let previous = st.flows.get(&meta.flow).map(|t| Previous {
            same_attempt: t.protocol == proto
                && meta.tcp_seq.is_some()
                && t.last_seq == meta.tcp_seq,
            answered: t.state == FlowState::Succeeded,
            level: t.level,
            retransmits: t.retransmits,
            sent_at: t.sent_at,
            host: Arc::clone(&t.host),
            app: t.app.clone(),
        });
        let retransmission = previous.as_ref().filter(|p| p.same_attempt);
        if let Some(prev) = retransmission {
            // Only a retransmission of an unanswered attempt made with what
            // the host gets now is evidence against it (an observed flow
            // that was auto-listed meanwhile, or a stale level, starts
            // afresh).
            if auto.retransmit_is_failure && prev.level == level && !prev.answered {
                let outcomes = self.flow_failed(st, cp, &meta.flow, reason::RETRANSMIT, now);
                st.push_pending(outcomes);
                level = targeted_now(&st.learned)
                    .then(|| effective_level(st.learned.get(&host), chain_len));
            }
        }

        let track = match previous {
            Some(prev) if *prev.host == *host => {
                let retransmits = if prev.same_attempt {
                    prev.retransmits.saturating_add(1)
                } else {
                    0
                };
                // A spurious retransmission of an answered attempt keeps it
                // answered (no new handshake timer).
                let keep_answered = prev.same_attempt && prev.answered;
                FlowTrack {
                    protocol: proto,
                    host: prev.host,
                    app: prev.app.or_else(|| meta.app.map(Arc::from)),
                    level,
                    last_seq: meta.tcp_seq,
                    sent_at: if keep_answered { prev.sent_at } else { now },
                    last_seen: now,
                    state: if keep_answered {
                        FlowState::Succeeded
                    } else {
                        FlowState::Pending
                    },
                    retransmits,
                }
            }
            _ => FlowTrack {
                protocol: proto,
                host: Arc::from(&*host),
                app: meta.app.map(Arc::from),
                level,
                last_seq: meta.tcp_seq,
                sent_at: now,
                last_seen: now,
                state: FlowState::Pending,
                retransmits: 0,
            },
        };
        let host_arc = Arc::clone(&track.host);
        st.flows.upsert(meta.flow, track);
        drop(guard);
        match level {
            Some(level) => desync(rule, level, Some(host_arc)),
            None => Decision::Pass(PassReason::Observing),
        }
    }

    fn decide_quic(
        &self,
        cp: &CompiledProfile,
        meta: &PacketMeta<'_>,
        sni: Option<&str>,
    ) -> Decision {
        if !self.in_scope(cp, meta) {
            return Decision::Pass(PassReason::OutOfScope);
        }
        let host = clean_host(sni);
        if self.override_strategy.load().is_some() {
            return Decision::Drop {
                host: host.map(|h| Arc::from(&*h)),
            };
        }
        let rule = &cp.profile.quic;
        if !rule.enabled
            || rule.action == QuicAction::Pass
            || !rule.ports.contains(meta.flow.remote.port())
        {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        match &host {
            None if !cp.hosts.all => return Decision::Pass(PassReason::NoHost),
            None => {}
            Some(h) => {
                if cp.hosts.exclude.matches(h) {
                    return Decision::Pass(PassReason::Excluded);
                }
                let targeted = cp.listed(h)
                    || (cp.profile.targets.auto_hostlist
                        && self
                            .state
                            .lock()
                            .learned
                            .get(h)
                            .is_some_and(|e| e.auto_listed));
                if !targeted {
                    return Decision::Pass(PassReason::NotTargeted);
                }
            }
        }
        let host = host.map(|h| Arc::from(&*h));
        match rule.action {
            QuicAction::Block => Decision::Drop { host },
            QuicAction::Desync if cp.quic_strategy.is_noop() => Decision::Pass(PassReason::Noop),
            QuicAction::Desync => Decision::Desync {
                strategy: Arc::clone(&cp.quic_strategy),
                level: 0,
                host,
            },
            QuicAction::Pass => Decision::Pass(PassReason::RuleDisabled),
        }
    }

    fn decide_voice(
        &self,
        cp: &CompiledProfile,
        meta: &PacketMeta<'_>,
        sub_enabled: bool,
    ) -> Decision {
        let voice = &cp.profile.voice;
        if !voice.enabled || !sub_enabled || !voice.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        if !self.in_scope(cp, meta) {
            return Decision::Pass(PassReason::OutOfScope);
        }
        if cp.voice_strategy.is_noop() {
            return Decision::Pass(PassReason::Noop);
        }
        Decision::Desync {
            strategy: Arc::clone(&cp.voice_strategy),
            level: 0,
            host: None,
        }
    }

    /// Records a failed attempt of the tracked flow `key` (marks it
    /// `Failed`) and applies auto mode: escalation of targeted hosts,
    /// auto-listing of observed ones.
    fn flow_failed(
        &self,
        st: &mut State,
        cp: &CompiledProfile,
        key: &FlowKey,
        why: &str,
        now: Instant,
    ) -> Vec<Outcome> {
        let Some(track) = st.flows.get_mut(key) else {
            return Vec::new();
        };
        track.state = FlowState::Failed;
        let (host, app, level, proto) = (
            Arc::clone(&track.host),
            track.app.clone(),
            track.level,
            track.protocol,
        );
        self.failures.fetch_add(1, Ordering::Relaxed);
        let unix = self.clock.unix(now);
        let auto = &cp.profile.auto;
        let threshold = auto.fail_threshold.max(1);
        let app = app.as_deref().map(str::to_owned);
        let mut out = Vec::with_capacity(2);
        let failure = OutcomeKind::Failure {
            reason: why.to_owned(),
        };

        let Some(level) = level else {
            // Observed (non-targeted) host.
            out.push(Outcome {
                host: host.to_string(),
                app: app.clone(),
                strategy: None,
                level: None,
                kind: failure,
            });
            let already = st.learned.get(&host).is_some_and(|e| e.auto_listed);
            if !cp.profile.targets.auto_hostlist
                || already
                || cp.listed(&host)
                || cp.hosts.exclude.matches(&host)
            {
                return out;
            }
            if st.observed.record_failure(&host, unix, auto.window) >= threshold {
                st.observed.remove(&host);
                let mut entry = st
                    .learned
                    .get(&host)
                    .cloned()
                    .unwrap_or_else(|| LearnedEntry::new(&*host, unix));
                entry.auto_listed = true;
                entry.level = 0;
                entry.failures = 0;
                entry.last_failure = Some(unix);
                entry.updated = unix;
                st.learned.upsert(entry);
                tracing::info!(host = %host, reason = why, "host auto-listed");
                out.push(Outcome {
                    host: host.to_string(),
                    app,
                    strategy: None,
                    level: Some(0),
                    kind: OutcomeKind::AutoListed,
                });
            }
            return out;
        };

        out.push(Outcome {
            host: host.to_string(),
            app: app.clone(),
            strategy: cp.strategy_label(proto, level).map(str::to_owned),
            level: Some(level),
            kind: failure,
        });
        // Without auto mode, or for a host the (possibly swapped) profile no
        // longer targets, there is nothing to learn.
        if !auto.enabled || !is_targeted(cp, &st.learned, &host) {
            return out;
        }
        let chain_len = cp.rule(proto).chain.len().max(1);
        let mut entry = st
            .learned
            .get(&host)
            .cloned()
            .unwrap_or_else(|| LearnedEntry::new(&*host, unix));
        let current = entry.level.min(chain_len - 1);
        if level != current {
            // Feedback about a level the host already moved away from.
            return out;
        }
        entry.level = current;
        if entry
            .last_failure
            .is_some_and(|t| unix.saturating_sub(t) > auto.window)
        {
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = Some(unix);
        entry.updated = unix;
        if entry.failures >= threshold && current + 1 < chain_len {
            let to = current + 1;
            entry.level = to;
            entry.failures = 0;
            self.escalations.fetch_add(1, Ordering::Relaxed);
            tracing::info!(host = %host, from = current, to, reason = why, "escalated");
            out.push(Outcome {
                host: host.to_string(),
                app,
                strategy: cp.strategy_label(proto, to).map(str::to_owned),
                level: Some(to),
                kind: OutcomeKind::Escalated { from: current, to },
            });
        }
        st.learned.upsert(entry);
        out
    }

    /// Records a successful attempt of the tracked flow `key` (marks it
    /// `Succeeded`).
    fn flow_succeeded(
        &self,
        st: &mut State,
        cp: &CompiledProfile,
        key: &FlowKey,
        now: Instant,
    ) -> Vec<Outcome> {
        let Some(track) = st.flows.get_mut(key) else {
            return Vec::new();
        };
        if track.state == FlowState::Succeeded {
            return Vec::new();
        }
        track.state = FlowState::Succeeded;
        let (host, app, level, proto) = (
            Arc::clone(&track.host),
            track.app.clone(),
            track.level,
            track.protocol,
        );
        let Some(level) = level else {
            st.observed.remove(&host);
            return Vec::new();
        };
        self.successes.fetch_add(1, Ordering::Relaxed);
        if cp.profile.auto.enabled {
            if let Some(existing) = st.learned.get(&host) {
                let unix = self.clock.unix(now);
                let chain_len = cp.rule(proto).chain.len().max(1);
                let mut entry = existing.clone();
                entry.successes = entry.successes.saturating_add(1);
                if level == entry.level.min(chain_len - 1) {
                    entry.failures = 0;
                }
                entry.last_success = Some(unix);
                entry.updated = unix;
                st.learned.upsert(entry);
            }
        }
        vec![Outcome {
            host: host.to_string(),
            app: app.as_deref().map(str::to_owned),
            strategy: cp.strategy_label(proto, level).map(str::to_owned),
            level: Some(level),
            kind: OutcomeKind::Success,
        }]
    }

    /// Marks a flow answered without drawing a conclusion (an observed host
    /// that answers is evidently reachable, so its failures are cleared).
    fn flow_answered(st: &mut State, key: &FlowKey) {
        let Some(t) = st.flows.get_mut(key) else {
            return;
        };
        t.state = FlowState::Succeeded;
        if t.level.is_none() {
            let host = Arc::clone(&t.host);
            st.observed.remove(&host);
        }
    }

    /// Feeds an inbound observation for `flow` (normalized, local = this host).
    /// Unknown flows are ignored (returns empty).
    ///
    /// * `ServerHello` (TLS flows): success.
    /// * `Reset`: failure when it arrives before any answer and within the
    ///   handshake timeout of the last ClientHello (and
    ///   `auto.reset-is-failure`); the flow is forgotten either way.
    /// * `HttpResponse` (HTTP flows): 2xx and redirects within the same site
    ///   are successes; 403, 451 and redirects to another site are failures;
    ///   anything else only marks the flow answered.
    /// * `Closed`: the flow is forgotten.
    pub fn on_signal(&self, flow: &FlowKey, signal: Signal, now: Instant) -> Vec<Outcome> {
        let cp = self.profile.load();
        let mut guard = self.state.lock();
        let st = &mut *guard;
        let Some(track) = st.flows.get_mut(flow) else {
            return Vec::new();
        };
        if now > track.last_seen {
            track.last_seen = now;
        }
        let (state, proto, sent_at) = (track.state, track.protocol, track.sent_at);
        let host = Arc::clone(&track.host);
        match signal {
            Signal::ServerHello if proto == Protocol::Tls => {
                self.flow_succeeded(st, &cp, flow, now)
            }
            Signal::ServerHello => Vec::new(),
            Signal::Reset => {
                let early = state == FlowState::Pending
                    && now.saturating_duration_since(sent_at) <= self.options.handshake_timeout;
                let out = if early && cp.profile.auto.reset_is_failure {
                    self.flow_failed(st, &cp, flow, reason::RESET, now)
                } else {
                    Vec::new()
                };
                st.flows.remove(flow);
                out
            }
            Signal::HttpResponse { status, location } if proto == Protocol::Http => {
                match classify_http(status, location.as_deref(), &host) {
                    HttpVerdict::Success => self.flow_succeeded(st, &cp, flow, now),
                    HttpVerdict::Failure(why) if state == FlowState::Pending => {
                        self.flow_failed(st, &cp, flow, why, now)
                    }
                    HttpVerdict::Failure(_) => Vec::new(),
                    HttpVerdict::Neutral => {
                        if state != FlowState::Succeeded {
                            Self::flow_answered(st, flow);
                        }
                        Vec::new()
                    }
                }
            }
            Signal::HttpResponse { .. } => Vec::new(),
            Signal::Closed => {
                st.flows.remove(flow);
                Vec::new()
            }
        }
    }

    /// Periodic maintenance (call ~1/s): handshake timeouts → failures,
    /// flow expiry.
    ///
    /// Also returns the outcomes concluded inside [`Policy::decide`] since
    /// the previous tick. Work per call is bounded; a backlog is finished by
    /// the following ticks.
    pub fn tick(&self, now: Instant) -> Vec<Outcome> {
        let cp = self.profile.load();
        let mut guard = self.state.lock();
        let st = &mut *guard;
        let mut out = std::mem::take(&mut st.pending);
        for key in st.flows.due_timeouts(now, MAX_TICK_WORK) {
            out.extend(self.flow_failed(st, &cp, &key, reason::TIMEOUT, now));
        }
        st.flows.expire(now, MAX_TICK_WORK);
        out
    }

    /// Records the TTL of an inbound SYN-ACK from `remote` for auto-TTL.
    pub fn record_synack_ttl(&self, remote: IpAddr, ttl: u8) {
        self.hops
            .lock()
            .record(remote.to_canonical(), ttl, Instant::now());
    }

    /// Estimated hop count to `remote`: `initial - observed` where initial is
    /// the smallest of 64/128/255 that is >= observed. None if never seen.
    pub fn hops(&self, remote: IpAddr) -> Option<u8> {
        self.hops.lock().hops(&remote.to_canonical())
    }

    /// Whether a DNS query for `qname` should be redirected (dns.mode =
    /// redirect and, with only-targets, the name is targeted or auto-listed).
    pub fn dns_should_redirect(&self, qname: &str) -> bool {
        let cp = self.profile.load();
        let dns = &cp.profile.dns;
        if dns.mode != DnsMode::Redirect {
            return false;
        }
        if !dns.only_targets {
            return true;
        }
        let Some(host) = clean_host(Some(qname)) else {
            return false;
        };
        if cp.hosts.exclude.matches(&host) {
            return false;
        }
        cp.listed(&host)
            || (cp.profile.targets.auto_hostlist
                && self
                    .state
                    .lock()
                    .learned
                    .get(&host)
                    .is_some_and(|e| e.auto_listed))
    }

    pub fn learned(&self) -> Vec<LearnedEntry> {
        self.state.lock().learned.entries()
    }

    /// Forgets one host (or everything with None). Returns entries removed.
    ///
    /// The host may be given as user input (`https://Discord.com/app`).
    pub fn forget(&self, host: Option<&str>) -> usize {
        let mut st = self.state.lock();
        match host {
            Some(h) => {
                let key = fastdpi_hostlist::normalize_host_input(h)
                    .unwrap_or_else(|| normalize_key(h).into_owned());
                st.observed.remove(&key);
                usize::from(st.learned.remove(&key))
            }
            None => {
                st.observed.clear();
                st.learned.clear()
            }
        }
    }

    /// Persists learned state if it changed and `auto.learn` is on.
    /// Returns whether a write happened.
    ///
    /// The file is written from a snapshot, so decisions are not blocked by
    /// disk I/O. In-memory stores never write.
    pub fn save_learned(&self) -> Result<bool, PolicyError> {
        if !self.profile.load().profile.auto.learn {
            return Ok(false);
        }
        let mut snapshot = {
            let st = self.state.lock();
            if !st.learned.is_dirty() || st.learned.path().is_none() {
                return Ok(false);
            }
            st.learned.clone()
        };
        snapshot.save()?;
        self.state.lock().learned.mark_saved(snapshot);
        Ok(true)
    }

    pub fn stats(&self) -> PolicyStats {
        let (tracked_flows, learned_hosts, auto_listed) = {
            let st = self.state.lock();
            (
                st.flows.len(),
                st.learned.len(),
                st.learned.auto_listed_count(),
            )
        };
        PolicyStats {
            tracked_flows,
            learned_hosts,
            auto_listed,
            successes: self.successes.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            escalations: self.escalations.load(Ordering::Relaxed),
        }
    }

    /// Protocol of a tracked flow, if any (diagnostics).
    pub fn flow_protocol(&self, flow: &FlowKey) -> Option<Protocol> {
        self.state.lock().flows.get(flow).map(|t| t.protocol)
    }
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("profile", &self.profile.load().profile.name)
            .field("override", &self.override_strategy.load().is_some())
            .field("pid_scope", &self.pid_scope())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// Classification of an HTTP response for auto mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpVerdict {
    Success,
    Failure(&'static str),
    Neutral,
}

fn classify_http(status: u16, location: Option<&str>, host: &str) -> HttpVerdict {
    match status {
        200..=299 => HttpVerdict::Success,
        403 => HttpVerdict::Failure(reason::HTTP_403),
        451 => HttpVerdict::Failure(reason::HTTP_451),
        300..=399 => match location.and_then(redirect_host) {
            Some(target) if !same_site(&target, host) => HttpVerdict::Failure(reason::REDIRECT),
            _ => HttpVerdict::Success,
        },
        _ => HttpVerdict::Neutral,
    }
}

/// Host of an absolute (`scheme://host/...`) or scheme-relative
/// (`//host/...`) Location; `None` for relative references.
fn redirect_host(location: &str) -> Option<String> {
    let l = location.trim();
    let absolute = l.starts_with("//")
        || l.find("://").is_some_and(|i| {
            l.get(..i).is_some_and(|scheme| {
                !scheme.is_empty()
                    && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            })
        });
    if !absolute {
        return None;
    }
    fastdpi_hostlist::normalize_host_input(l)
}

/// Same host, one a subdomain of the other, or the same registrable part
/// (`youtube.com` / `m.youtube.com`, `www.google.com` / `consent.google.com`,
/// `a.example.com.tr` / `b.example.com.tr`).
fn same_site(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('.');
    let b = b.trim_end_matches('.');
    if a.eq_ignore_ascii_case(b) || is_subdomain(a, b) || is_subdomain(b, a) {
        return true;
    }
    match (site_key(a), site_key(b)) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

/// `sub` ends with `.parent` (ASCII case-insensitive).
fn is_subdomain(sub: &str, parent: &str) -> bool {
    let (s, p) = (sub.as_bytes(), parent.as_bytes());
    s.len() > p.len() + 1
        && s.get(s.len() - p.len() - 1) == Some(&b'.')
        && s.get(s.len() - p.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(p))
}

/// Second-level labels that are public suffixes under country codes
/// (`com.tr`, `co.uk`, `org.br`, ...).
const COUNTRY_SECOND_LEVELS: &[&str] = &[
    "ac", "co", "com", "edu", "gen", "go", "gov", "k12", "ltd", "mil", "ne", "net", "nic", "or",
    "org", "plc", "sch", "web",
];

/// Approximate registrable domain: the last two labels, or three under a
/// country code with a well-known second level (`com.tr`, `co.uk`).
/// `None` for IP literals and single labels.
fn site_key(host: &str) -> Option<&str> {
    if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
        return None;
    }
    let mut dots = host.rmatch_indices('.').map(|(i, _)| i);
    let last = dots.next()?;
    let Some(second) = dots.next() else {
        return Some(host);
    };
    let tld = host.get(last + 1..)?;
    let sld = host.get(second + 1..last)?;
    let keep_three = tld.len() == 2
        && COUNTRY_SECOND_LEVELS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(sld));
    let start = if keep_three {
        dots.next().map_or(0, |i| i + 1)
    } else {
        second + 1
    };
    host.get(start..)
}

/// Convenience: compile + learned store from disk in one call.
pub fn load_policy(
    profile: &Profile,
    paths: &Paths,
    options: PolicyOptions,
) -> Result<Policy, PolicyError> {
    let compiled = CompiledProfile::compile(profile, paths)?;
    let learned = LearnedStore::load(&paths.learned_file(), &profile.name)?;
    Ok(Policy::new(compiled, learned, options))
}

#[doc(hidden)]
pub fn _unused(_: &Path) {}

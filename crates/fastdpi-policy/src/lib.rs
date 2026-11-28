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

use fastdpi_config::{Paths, Profile};
use fastdpi_desync::Strategy;
use fastdpi_packet::FlowKey;
use fastdpi_proto::{L7, Protocol};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub mod filter;
pub mod learned;

pub use filter::KernelFilters;
pub use learned::{LearnedEntry, LearnedStore};

/// Errors from compiling a profile or persisting state.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("{field}: invalid strategy '{text}': {source}")]
    Strategy { field: String, text: String, source: fastdpi_desync::StrategyError },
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
    // implementation-defined extra fields (normalized app matchers, ...)
    _private: (),
}

impl CompiledProfile {
    /// Compiles `profile`: loads `targets.lists` (built-in names via
    /// fastdpi-hostlist, otherwise files via `paths.resolve_list`), inline
    /// `domains` and `exclude`; parses every strategy (errors name the field,
    /// e.g. `tls.fallback[1]`).
    pub fn compile(profile: &Profile, paths: &Paths) -> Result<CompiledProfile, PolicyError> {
        let _ = (profile, paths);
        todo!("fastdpi-policy: CompiledProfile::compile")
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
        todo!("fastdpi-policy: CompiledProfile::needs_process_info")
    }

    /// Case-insensitive match of an exe name against scope rules.
    pub fn app_in_scope(&self, app: Option<&str>) -> bool {
        let _ = app;
        todo!("fastdpi-policy: CompiledProfile::app_in_scope")
    }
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
    Drop { host: Option<Arc<str>> },
    Desync { strategy: Arc<Strategy>, level: usize, host: Option<Arc<str>> },
}

/// Feedback about a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// TLS ServerHello received from the remote: handshake progressed.
    ServerHello,
    /// TCP RST received from the remote.
    Reset,
    /// HTTP response head received (status, Location).
    HttpResponse { status: u16, location: Option<String> },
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
    Failure { reason: String },
    /// Host moved from level `from` to level `to`.
    Escalated { from: usize, to: usize },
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
        Self { handshake_timeout: Duration::from_secs(5), flow_ttl: Duration::from_secs(60), max_flows: 65536 }
    }
}

/// The decision engine.
pub struct Policy {
    // implementation-defined: ArcSwap<CompiledProfile>, Mutex<FlowTable>,
    // Mutex<LearnedStore>, Mutex<HopCache>, overrides, atomics for stats
    _private: (),
}

impl Policy {
    pub fn new(profile: CompiledProfile, learned: LearnedStore, options: PolicyOptions) -> Policy {
        let _ = (profile, learned, options);
        todo!("fastdpi-policy: Policy::new")
    }

    /// Atomically replaces the profile. Tracked flows are kept; learned
    /// state is switched to the new profile's namespace.
    pub fn swap_profile(&self, profile: CompiledProfile) {
        let _ = profile;
        todo!("fastdpi-policy: Policy::swap_profile")
    }

    pub fn profile(&self) -> Arc<CompiledProfile> {
        todo!("fastdpi-policy: Policy::profile")
    }

    /// Tuner support: when set, every in-scope TLS/HTTP packet is desynced
    /// with this strategy regardless of targets and learning (level 0), and
    /// in-scope QUIC Initials are dropped. `None` restores normal operation.
    pub fn set_override(&self, strategy: Option<Strategy>) {
        let _ = strategy;
        todo!("fastdpi-policy: Policy::set_override")
    }

    /// Tuner support: restrict the scope to a single PID (in addition to the
    /// profile scope being ignored). `None` restores the profile scope.
    pub fn set_pid_scope(&self, pid: Option<u32>) {
        let _ = pid;
        todo!("fastdpi-policy: Policy::set_pid_scope")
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
    pub fn decide(&self, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let _ = (meta, l7);
        todo!("fastdpi-policy: Policy::decide")
    }

    /// Feeds an inbound observation for `flow` (normalized, local = this host).
    /// Unknown flows are ignored (returns empty).
    pub fn on_signal(&self, flow: &FlowKey, signal: Signal, now: Instant) -> Vec<Outcome> {
        let _ = (flow, signal, now);
        todo!("fastdpi-policy: Policy::on_signal")
    }

    /// Periodic maintenance (call ~1/s): handshake timeouts → failures,
    /// flow expiry.
    pub fn tick(&self, now: Instant) -> Vec<Outcome> {
        let _ = now;
        todo!("fastdpi-policy: Policy::tick")
    }

    /// Records the TTL of an inbound SYN-ACK from `remote` for auto-TTL.
    pub fn record_synack_ttl(&self, remote: IpAddr, ttl: u8) {
        let _ = (remote, ttl);
        todo!("fastdpi-policy: Policy::record_synack_ttl")
    }

    /// Estimated hop count to `remote`: `initial - observed` where initial is
    /// the smallest of 64/128/255 that is >= observed. None if never seen.
    pub fn hops(&self, remote: IpAddr) -> Option<u8> {
        let _ = remote;
        todo!("fastdpi-policy: Policy::hops")
    }

    /// Whether a DNS query for `qname` should be redirected (dns.mode =
    /// redirect and, with only-targets, the name is targeted or auto-listed).
    pub fn dns_should_redirect(&self, qname: &str) -> bool {
        let _ = qname;
        todo!("fastdpi-policy: Policy::dns_should_redirect")
    }

    pub fn learned(&self) -> Vec<LearnedEntry> {
        todo!("fastdpi-policy: Policy::learned")
    }

    /// Forgets one host (or everything with None). Returns entries removed.
    pub fn forget(&self, host: Option<&str>) -> usize {
        let _ = host;
        todo!("fastdpi-policy: Policy::forget")
    }

    /// Persists learned state if it changed and `auto.learn` is on.
    /// Returns whether a write happened.
    pub fn save_learned(&self) -> Result<bool, PolicyError> {
        todo!("fastdpi-policy: Policy::save_learned")
    }

    pub fn stats(&self) -> PolicyStats {
        todo!("fastdpi-policy: Policy::stats")
    }

    /// Protocol of a tracked flow, if any (diagnostics).
    pub fn flow_protocol(&self, flow: &FlowKey) -> Option<Protocol> {
        let _ = flow;
        todo!("fastdpi-policy: Policy::flow_protocol")
    }
}

/// Convenience: compile + learned store from disk in one call.
pub fn load_policy(profile: &Profile, paths: &Paths, options: PolicyOptions) -> Result<Policy, PolicyError> {
    let compiled = CompiledProfile::compile(profile, paths)?;
    let learned = LearnedStore::load(&paths.learned_file(), &profile.name)?;
    Ok(Policy::new(compiled, learned, options))
}

#[doc(hidden)]
pub fn _unused(_: &Path) {}

//! The decision layer of fastdpi ("the brain"). Pure Rust, platform
//! independent and fully unit-testable: it never touches the network.
//!
//! For every first-flight packet the engine intercepts, [`Policy::decide`]
//! answers *pass*, *drop* or *desync with strategy S*. It considers:
//!
//! 1. **Scope** – which process sent it (`scope.mode`, `apps`,
//!    `exclude-apps`, or a PID restriction used by the tuner).
//! 2. **Targets** – is the hostname (SNI / Host / QUIC SNI) in the target
//!    lists, `all = true`, or auto-listed by the smart mode? Failing that,
//!    is the destination address in `targets.ips` / `targets.ip-lists`
//!    ([`ipset`])? Exclusions by name always win.
//! 3. **Escalation level** – auto mode keeps a per-host level into the rule's
//!    chain `[strategy, fallback...]`, learned from feedback, one for TLS and
//!    one for plain HTTP. Hosts that a `[[rules]]` entry matches use that
//!    rule's chains and are learned per rule ([`rules`]).
//!
//! Feedback arrives through [`Policy::on_signal`] and [`Policy::tick`]:
//!
//! * **Failures**: a RST before the answer, a ClientHello retransmitted
//!   twice (once is packet loss more often than not), no answer within the
//!   timeout (for plain HTTP only after a desync, and weaker evidence: see
//!   [`Evidence::Unanswered`]); for plain HTTP, a 451 or a redirect that
//!   looks like a block page (see `blockpage`); a ServerHello that answers
//!   one of the *fakes* (it echoes the fake's session id, see
//!   [`fastdpi_desync::Plan`]): the fake reached the server, and when its
//!   TTL should have stopped it (with or without other fooling), the hop
//!   estimate for that address is lowered below that TTL instead of
//!   escalating ([`Policy::hops`]); a plaintext TLS alert from the server
//!   after a desync ([`Signal::Alert`]), which is how a TLS 1.2 server that
//!   took a fake for the hello shows it (its session id echo cannot).
//! * **Successes**: an HTTP response that is no block page; for TLS, the
//!   ServerHello when `auto.success-bytes` is 0. Otherwise a desynced TLS
//!   connection must also *receive* `success-bytes` from the server,
//!   because some DPI lets the handshake through and freezes the
//!   connection after ~16 KB. One the server closes below that is no
//!   success: a short exchange it ends looks the same as a handshake a fake
//!   broke, so it says nothing, unless the server hung up on the client's
//!   first data after the answer without a word (a failure). One that is
//!   stuck below that for
//!   [`PolicyOptions::stall_timeout`] is a failure ("stalled"): the
//!   server's stream stopped in the middle of a write, or the client's
//!   first data after the answer got nothing back. One that is merely idle
//!   (the server finished its last write and owes the client nothing, like
//!   an HTTP/2 connection kept open after a small answer), one the client
//!   closes, and one still receiving after
//!   [`PolicyOptions::confirm_timeout`] say nothing either way. The engine
//!   feeds the server's progress with [`Signal::Data`] from a sampled
//!   kernel filter and the client's writes with [`Signal::ClientData`]
//!   (see [`filter`]).
//!
//! After `auto.fail-threshold` failures within `auto.window` the host moves
//! one level up the chain. Only *fresh* failures count: those of
//! connections started at the host's current level after it got there. A
//! browser opens several connections at once, and those that failed at one
//! level (or were moved up by a retransmission) say nothing about the next.
//! A host also stays `auto.dwell` seconds on a level, and only a failure
//! after that moves it on. When the last level fails the same way, the whole
//! chain is used up: the host starts over at level 0, and each such restart
//! doubles the dwell until a connection succeeds, so a host nothing works
//! for keeps being retried, ever more slowly, instead of staying on a level
//! that keeps failing. A non-targeted host that fails while
//! `targets.auto-hostlist` is on becomes *auto-listed* at level 0; redirects
//! and stalls alone never auto-list a host. Listing counts as a level
//! change: connections started while the host was only observed are not
//! fresh, and never count towards escalating it. Successes reset the failure
//! counter. Learned state persists in a [`LearnedStore`], each level with
//! the strategy it stands for: when a profile's chain is reordered or
//! edited, a level follows its strategy (see [`Policy::swap_profile`]).
//!
//! When many sites fail at once with hardly any working, a captive portal or
//! a network outage is far likelier than censorship: learning holds until
//! sites work again ([`outage`]).
//!
//! Learning decays ([`decay`]): a quiet period with successes lowers a level
//! by one (a failure right after returns to it at once), auto-listed hosts
//! expire after a period without failures, and unseen entries are forgotten.
//!
//! Thread-safety: `Policy` is `Send + Sync`; `decide`/`on_signal` are called
//! concurrently from several engine threads. The compiled profile is swapped
//! atomically (`arc-swap`), mutable state lives behind short `parking_lot`
//! locks.

use arc_swap::{ArcSwap, ArcSwapOption};
use fastdpi_config::{DnsMode, Paths, Profile, QuicAction, StrategySpec};
use fastdpi_desync::{FakeHello, Strategy};
use fastdpi_hostlist::{HostFilter, HostList};
use fastdpi_packet::FlowKey;
use fastdpi_proto::tls::SessionId;
use fastdpi_proto::{L7, Protocol};
use flows::{Confirm, FlowState, FlowTable, MAX_FAKES};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

mod apps;
pub mod blockpage;
pub mod decay;
pub mod filter;
mod flows;
mod hops;
pub mod ipset;
pub mod learned;
mod outage;
pub mod psl;
pub mod rules;
pub mod server_os;

pub use decay::{DecayEvent, DecayRules, DecayState};
pub use filter::KernelFilters;
pub use flows::RuleKind;
pub use ipset::IpSet;
pub use learned::{LearnedEntry, LearnedStore, LearnedStrategy};
pub use server_os::ServerOs;

/// Errors from compiling a profile or persisting state.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("{field}: invalid strategy '{text}': {source}")]
    Strategy { field: String, text: String, source: fastdpi_desync::StrategyError },
    #[error("host list '{name}': {message}")]
    HostList { name: String, message: String },
    #[error("IP list '{name}': {message}")]
    IpList { name: String, message: String },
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
    /// `targets.ips` and `targets.ip-lists`.
    pub ips: IpSet,
    pub tls: CompiledRule,
    pub http: CompiledRule,
    /// QUIC strategy (only meaningful when action = desync).
    pub quic_strategy: Arc<Strategy>,
    pub voice_strategy: Arc<Strategy>,
    /// `[[rules]]`, checked before the profile-level chains.
    pub rules: rules::CompiledRules,
    scope: apps::AppScope,
}

impl CompiledProfile {
    /// Compiles `profile`: loads `targets.lists` (built-in names via
    /// fastdpi-hostlist, otherwise files via `paths.resolve_list`), inline
    /// `domains` and `exclude`, `ips` and `ip-lists` (files via
    /// `paths.resolve_list`); parses every strategy (errors name the field,
    /// e.g. `tls.fallback[1]`).
    ///
    /// An inline pattern the engine cannot use is an error, never skipped:
    /// a dropped `exclude` would modify the very hosts it protects. Invalid
    /// lines of list files are skipped with a warning that names them.
    pub fn compile(profile: &Profile, paths: &Paths) -> Result<CompiledProfile, PolicyError> {
        let targets = &profile.targets;
        let mut include = HostList::new();
        for name in &targets.lists {
            load_list(&mut include, name, paths, "targets.lists")?;
        }
        add_patterns(&mut include, "targets.domains", &targets.domains)?;
        let mut exclude = HostList::new();
        add_patterns(&mut exclude, "targets.exclude", &targets.exclude)?;
        Ok(CompiledProfile {
            hosts: HostFilter { all: targets.all, include, exclude },
            ips: compile_ips(targets, paths)?,
            tls: compile_rule("tls", &profile.tls)?,
            http: compile_rule("http", &profile.http)?,
            quic_strategy: parse_strategy("quic.strategy", &profile.quic.strategy)?,
            voice_strategy: parse_strategy("voice.strategy", &profile.voice.strategy)?,
            rules: rules::CompiledRules::compile(&profile.rules, paths)?,
            scope: apps::AppScope::new(&profile.scope),
            profile: profile.clone(),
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
        self.scope.needs_process_info()
    }

    /// Case-insensitive match of an exe name against scope rules.
    ///
    /// An unknown sender (`None`) is in scope only in global mode.
    pub fn app_in_scope(&self, app: Option<&str>) -> bool {
        self.scope.contains(app)
    }

    fn rule(&self, kind: RuleKind) -> &CompiledRule {
        match kind {
            RuleKind::Tls => &self.tls,
            RuleKind::Http => &self.http,
        }
    }
}

/// Loads host list `name` (named by `field`) into `list`. Lines that hold
/// no valid pattern are skipped, since community lists can be large and
/// one bad line should not stop the engine, but never silently: the
/// warning counts them and quotes the first few.
fn load_list(list: &mut HostList, name: &str, paths: &Paths, field: &str) -> Result<(), PolicyError> {
    let result = if fastdpi_hostlist::builtin::get(name).is_some() {
        list.load_builtin(name)
    } else {
        // Through the reader of `paths`: the engine's opens the file once,
        // checks that handle and reads from it.
        let path = paths.resolve_list(name);
        paths
            .read_list(&path)
            .map(|bytes| list.load_bytes(&bytes))
            .map_err(|source| fastdpi_hostlist::HostListError::Io { path: path.display().to_string(), source })
    };
    let stats = result.map_err(|e| PolicyError::HostList { name: name.to_string(), message: e.to_string() })?;
    if let Some(summary) = stats.rejected_summary() {
        tracing::warn!(list = %name, field, rejected = stats.rejected, "host list '{name}': {summary}");
    }
    Ok(())
}

/// Adds the inline patterns of `field` (`targets.domains`, `rules[1].exclude`)
/// to `list`. An invalid one is an error naming it: validation rejects
/// them, and a profile that got past it must not lose one silently.
fn add_patterns(list: &mut HostList, field: &str, patterns: &[String]) -> Result<(), PolicyError> {
    for (i, pattern) in patterns.iter().enumerate() {
        list.try_insert(pattern).map_err(|e| PolicyError::Invalid(format!("{field}[{i}]: {e}")))?;
    }
    Ok(())
}

fn compile_ips(targets: &fastdpi_config::Targets, paths: &Paths) -> Result<IpSet, PolicyError> {
    let mut ranges = Vec::new();
    for (i, entry) in targets.ips.iter().enumerate() {
        let range = entry.parse().map_err(|e| PolicyError::Invalid(format!("targets.ips[{i}]: {e}")))?;
        ranges.push(range);
    }
    for name in &targets.ip_lists {
        let path = paths.resolve_list(name);
        let (list, stats) = paths
            .read_list(&path)
            .map(|bytes| ipset::parse_bytes(&bytes))
            .map_err(|e| PolicyError::IpList { name: name.clone(), message: format!("{}: {e}", path.display()) })?;
        if stats.rejected > 0 {
            tracing::warn!(list = %name, rejected = stats.rejected, "IP list has lines that are not addresses; skipped");
        }
        ranges.extend(list);
    }
    Ok(IpSet::from_ranges(ranges))
}

fn parse_strategy(field: &str, spec: &StrategySpec) -> Result<Arc<Strategy>, PolicyError> {
    spec.parse().map(Arc::new).map_err(|source| PolicyError::Strategy {
        field: field.to_string(),
        text: spec.as_str().to_string(),
        source,
    })
}

fn compile_rule(name: &str, rule: &fastdpi_config::TcpRule) -> Result<CompiledRule, PolicyError> {
    let mut chain = vec![parse_strategy(&format!("{name}.strategy"), &rule.strategy)?];
    for (i, spec) in rule.fallback.iter().enumerate() {
        chain.push(parse_strategy(&format!("{name}.fallback[{i}]"), spec)?);
    }
    Ok(CompiledRule { enabled: rule.enabled, ports: rule.ports.clone(), chain })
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
    /// No hostname could be extracted, targets are not `all` and no IP set
    /// covers the destination.
    NoHost,
    /// Protocol rule disabled or port not covered.
    RuleDisabled,
    /// Strategy is a no-op.
    Noop,
    /// The destination is on this network (see [`is_local_destination`])
    /// and no `targets.ips` entry names it.
    LocalDestination,
    /// The server looks like Windows and every level the host could use
    /// sends fakes only an MD5 option protects, which Windows accepts as
    /// data (see [`server_os`]).
    WindowsServer,
}

/// Addresses on this network or a VPN's: loopback, RFC 1918, shared
/// (CGNAT and Tailscale, 100.64.0.0/10), link-local, unique-local and
/// unspecified. Nobody censors them, and a fake sent there arrives with a
/// full TTL: an MD5-signed one becomes stream data on a Windows server on
/// the LAN. GoodbyeDPI leaves them alone too.
pub fn is_local_destination(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (a == 100 && (64..128).contains(&b))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_destination(std::net::IpAddr::V4(v4));
            }
            v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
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
    /// `session_id` is the session id it echoes, when it could be read; a
    /// TLS 1.3 server echoes the one of the hello it answered.
    ServerHello {
        session_id: Option<SessionId>,
        /// The server chose TLS 1.2 or older (no `supported_versions`
        /// extension naming 1.3). Such a server must answer the client's
        /// Finished right away with its own.
        tls12: bool,
    },
    /// TCP RST received from the remote.
    Reset,
    /// HTTP response head received (status, Location).
    HttpResponse { status: u16, location: Option<String> },
    /// A segment of the server's stream: `len` payload bytes at sequence
    /// number `seq`, with FIN when the server closed its side and `push`
    /// when it ended a write of the server (PSH). Send it for the answer
    /// itself too (right after its `ServerHello`), so progress is counted
    /// from there.
    Data { seq: u32, len: u32, fin: bool, push: bool },
    /// The client sent data on the connection (a segment that ended one of
    /// its writes), after the first flight.
    ClientData,
    /// A plaintext TLS alert from the server (a 2-byte alert record): it
    /// gave up on the handshake. After a desync, most often because a fake
    /// reached it (see `alert_verdict`); TLS 1.3 servers encrypt their
    /// alerts once they sent the ServerHello.
    Alert,
    /// The client closed or reset the connection.
    ClientClosed,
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
    /// Host moved from level `from` to level `to`: up the chain, or from
    /// its last level back to 0 when every level failed.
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
    /// Levels changed by failures, restarts included.
    pub escalations: u64,
    /// Hosts that started over at level 0 because every level failed.
    #[serde(default)]
    pub restarts: u64,
    /// Levels lowered by decay.
    #[serde(default)]
    pub deescalations: u64,
    /// Auto-listed hosts that expired.
    #[serde(default)]
    pub unlisted: u64,
    /// Entries deleted by decay.
    #[serde(default)]
    pub forgotten: u64,
    /// Fakes the server answered (they echoed in its ServerHello).
    #[serde(default)]
    pub fakes_reached: u64,
    /// Desynced TLS connections stuck below `auto.success-bytes`.
    #[serde(default)]
    pub stalls: u64,
    /// Broad outages seen (a captive portal, a dead uplink): many sites
    /// failing at once with hardly any working (see `outage`).
    #[serde(default)]
    pub outages: u64,
    /// Learning holds because of such an outage.
    #[serde(default)]
    pub learning_held: bool,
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
    /// A connection that got an answer but not yet `auto.success-bytes`,
    /// and that has been stuck for this long, has stalled: the server's
    /// stream stopped in the middle of a write, or the client's first data
    /// after the answer got nothing back. A merely idle one (the server
    /// finished its last write) has not. A server stopped in the middle of
    /// its handshake flight before the client sent anything is judged
    /// after `handshake_timeout` instead.
    pub stall_timeout: Duration,
    /// Such a connection that keeps receiving but stays below
    /// `auto.success-bytes` this long after the answer is let go without a
    /// verdict. Must be shorter than `flow_ttl`.
    pub confirm_timeout: Duration,
}

impl Default for PolicyOptions {
    /// The stall timeout is above the 10 s after which Chromium closes a
    /// preconnected socket it did not use, so such a socket is closed (and
    /// let go) before it could count as stalled.
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            flow_ttl: Duration::from_secs(60),
            max_flows: 65536,
            stall_timeout: Duration::from_secs(15),
            confirm_timeout: Duration::from_secs(45),
        }
    }
}

/// The decision engine.
///
/// Lock order, wherever more than one is held: `flows` before `learning`,
/// and `flows` before `hops`.
pub struct Policy {
    profile: ArcSwap<CompiledProfile>,
    flows: Mutex<FlowTable>,
    learning: Mutex<Learning>,
    hops: Mutex<hops::HopCache>,
    override_strategy: ArcSwapOption<Strategy>,
    /// `NO_PID` when unset.
    pid_scope: AtomicU64,
    options: PolicyOptions,
    successes: AtomicU64,
    failures: AtomicU64,
    escalations: AtomicU64,
    restarts: AtomicU64,
    deescalations: AtomicU64,
    unlisted: AtomicU64,
    forgotten: AtomicU64,
    fakes_reached: AtomicU64,
    stalls: AtomicU64,
    /// Seconds added to the wall clock; only tests move it.
    clock_skew: AtomicU64,
}

const NO_PID: u64 = u64::MAX;

/// How often `tick` applies the decay rules.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// Decay events kept for [`Policy::take_decay_events`]; the oldest go first
/// when nobody collects them.
const MAX_DECAY_EVENTS: usize = 1024;

/// Retransmissions of a first flight that count as a failure: one is
/// packet loss more often than censorship (see `decide_tcp`). The
/// handshake timeout still counts from the last one.
const RETRANSMISSIONS_FOR_FAILURE: u8 = 2;

/// How long a level change is remembered in memory (beyond the longest
/// dwell). Far longer than a flow waits for its verdict.
const RUN_MEMORY: Duration = Duration::from_secs(600);

/// Mutable auto-mode state.
struct Learning {
    store: LearnedStore,
    /// Failures per host inside the current `auto.window`. Kept in memory
    /// only, so a single timeout never reaches the state file.
    windows: HashMap<String, FailWindow>,
    /// Outcomes produced inside `decide` (retransmissions), handed out by
    /// the next `tick`.
    pending: Vec<Outcome>,
    /// When `tick` last applied the decay rules.
    maintained_at: Option<Instant>,
    /// Changes made by decay, until [`Policy::take_decay_events`].
    decay_events: Vec<DecayEvent>,
    /// Hosts whose level changed (or that were auto-listed) in the last
    /// [`RUN_MEMORY`]: since when, and the epoch that opened. A flow
    /// remembers its host's epoch when it starts; its failures count
    /// towards escalating or listing only while that epoch is still the
    /// host's.
    runs: HashMap<String, Run>,
    /// The epoch of hosts without a run.
    base_epoch: u64,
    /// The last epoch handed out; epochs are never reused.
    last_epoch: u64,
    /// Holds learning during broad outages.
    outage: outage::OutageGuard,
}

/// A host's stay on its current level.
#[derive(Debug, Clone, Copy)]
struct Run {
    epoch: u64,
    /// When the level changed.
    at: Instant,
    /// The level was reached by escalating: `auto.dwell` applies.
    dwell: bool,
}

impl Learning {
    fn new(store: LearnedStore) -> Self {
        Learning {
            store,
            windows: HashMap::new(),
            pending: Vec::new(),
            maintained_at: None,
            decay_events: Vec::new(),
            runs: HashMap::new(),
            base_epoch: 0,
            last_epoch: 0,
            outage: outage::OutageGuard::default(),
        }
    }

    /// Whether `host` (a plain name) is auto-listed, by its TLS or its
    /// plain-HTTP connections: either targets it.
    fn auto_listed(&self, host: &str) -> bool {
        let listed = |key: &str| self.store.get(key).is_some_and(|e| e.auto_listed);
        listed(host) || listed(&format!("{}{host}", rules::HTTP_KEY_PREFIX))
    }

    /// The epoch of `host`'s current level.
    fn epoch_of(&self, host: &str) -> u64 {
        self.runs.get(host).map_or(self.base_epoch, |run| run.epoch)
    }

    /// Records that `host`'s level changed at `now`, or that it was
    /// auto-listed: flows started before tested another level, or none.
    /// `dwell` when it escalated.
    fn level_changed(&mut self, host: &str, now: Instant, dwell: bool) {
        self.last_epoch += 1;
        self.runs.insert(host.to_string(), Run { epoch: self.last_epoch, at: now, dwell });
    }

    /// Records that any level may have changed (another profile, or the
    /// whole store forgotten): every flow in flight tested an old one.
    fn all_changed(&mut self) {
        self.last_epoch += 1;
        self.base_epoch = self.last_epoch;
        self.runs.clear();
    }

    /// Whether `host` has stayed long enough on its level to move on:
    /// `dwell` since it escalated there.
    fn dwelt(&self, host: &str, now: Instant, dwell: Duration) -> bool {
        self.runs.get(host).is_none_or(|run| !run.dwell || now.saturating_duration_since(run.at) >= dwell)
    }
}

#[derive(Debug, Clone, Copy)]
struct FailWindow {
    count: u32,
    /// Failures in `count` backed by more than a redirect.
    strong: u32,
    since: Instant,
}

/// How much a failure says about censorship.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// No answer, a reset, a hello retransmitted twice or HTTP 451.
    Strong,
    /// A redirect that looks like a block page. Counts towards escalating a
    /// targeted host, but never auto-lists a host on its own: a redirect is
    /// the server's (or a shortener's) business far more often than the
    /// censor's.
    Redirect,
    /// A desynced connection that got stuck (or was reset) after the answer
    /// but before `auto.success-bytes` (see [`flows::Confirm::stall_clock`]).
    /// Counts towards escalating, never auto-lists: it is read from a
    /// sample of the server's packets, weaker evidence than no answer at
    /// all.
    Stall,
    /// A TTL-limited fake (see [`FakeHello::ttl`]) reached the server: the
    /// hop estimate was too high, not the strategy wrong. That holds when
    /// it carried other fooling too: `fake(ttl=auto, fooling=md5sig)`
    /// reaches a Windows server, which accepts MD5-signed segments, only
    /// when its TTL got too far. Reported, and the server's estimate is
    /// lowered, but it never escalates: escalating there moves a host off a
    /// working strategy (in Turkey, onto badseq fakes the DPI ignores, or
    /// from a TTL-limited MD5 fake to an MD5-only one, which every Windows
    /// server takes). Once the estimate is below 3 hops no TTL is trusted
    /// and the fakes are not TTL-limited any more, so a fake that still
    /// gets through counts as [`Evidence::Strong`].
    Calibration,
    /// A desynced plain-HTTP request without a response head within the
    /// timeout. A long poll or a slow upload looks just the same, while a
    /// request a DPI drops is retransmitted and one it blocks gets a reset
    /// or a block page. Counts towards escalating the host's HTTP level,
    /// never auto-lists; an observed request that goes unanswered says
    /// nothing at all.
    Unanswered,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// What a plaintext TLS alert from the server says about a desynced flow:
/// the reason, the evidence and the TTL to calibrate with.
///
/// A plaintext alert ends a handshake the server gave up on. After a
/// desync that is most often a fake the server took for the client's
/// hello: a Windows server accepts MD5-signed fakes, answers the fake's
/// hello, and rejects what the real one appends (or a Finished that does
/// not match), and a TLS 1.2 server, which answers with a session id of
/// its own, gives no other sign of it. When every fake sent on the flow
/// was TTL-limited, a fake that got there means the TTL was too high: the
/// estimate is lowered below the largest one instead of escalating, as for
/// an echoed fake. Otherwise it is a failure like any other.
fn alert_verdict(state: &FlowState) -> (String, Evidence, Option<u8>) {
    let limited = !state.fakes.is_empty() && state.fakes.iter().all(|f| f.ttl.is_some());
    match state.fakes.iter().filter_map(|f| f.ttl).max().filter(|_| limited) {
        Some(ttl) => (format!("handshake alert from the server (ttl {ttl})"), Evidence::Calibration, Some(ttl)),
        None => ("handshake alert from the server".to_string(), Evidence::Strong, None),
    }
}

/// Turns the strategy chosen for a packet into a decision.
fn strategy_decision(strategy: Arc<Strategy>, level: usize, host: Option<Arc<str>>) -> Decision {
    if strategy.is_drop() {
        Decision::Drop { host }
    } else if strategy.is_noop() {
        Decision::Pass(PassReason::Noop)
    } else {
        Decision::Desync { strategy, level, host }
    }
}

impl Policy {
    /// Learned levels follow their strategies into `profile`'s chains, as
    /// in [`Policy::swap_profile`].
    pub fn new(profile: CompiledProfile, learned: LearnedStore, options: PolicyOptions) -> Policy {
        let mut learned = learned;
        learned.switch_profile(profile.name());
        rebase(&profile, &mut learned, unix_now());
        Policy {
            profile: ArcSwap::from_pointee(profile),
            flows: Mutex::new(FlowTable::new(options.max_flows)),
            learning: Mutex::new(Learning::new(learned)),
            hops: Mutex::new(hops::HopCache::default()),
            override_strategy: ArcSwapOption::empty(),
            pid_scope: AtomicU64::new(NO_PID),
            options,
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            escalations: AtomicU64::new(0),
            restarts: AtomicU64::new(0),
            deescalations: AtomicU64::new(0),
            unlisted: AtomicU64::new(0),
            forgotten: AtomicU64::new(0),
            fakes_reached: AtomicU64::new(0),
            stalls: AtomicU64::new(0),
            clock_skew: AtomicU64::new(0),
        }
    }

    /// Wall-clock time in Unix seconds, as stored in learned entries.
    fn unix_now(&self) -> u64 {
        unix_now().saturating_add(self.clock_skew.load(Ordering::Relaxed))
    }

    /// Moves the wall clock forward (tests of decay over days).
    #[cfg(test)]
    fn advance_clock(&self, by: Duration) {
        self.clock_skew.fetch_add(by.as_secs(), Ordering::Relaxed);
    }

    /// Atomically replaces the profile. Tracked flows are kept; learned
    /// state is switched to the new profile's namespace.
    ///
    /// The chains may have changed (a reordered or edited profile), so every
    /// learned level follows the strategy it stands for: it stays when the
    /// chain still has that strategy at that level, moves with it when it
    /// moved, and starts again at level 0 when it is gone. Entries written
    /// before levels kept their strategy stay as they are. Failures of flows
    /// already in flight no longer count: they tested the old chains.
    pub fn swap_profile(&self, profile: CompiledProfile) {
        let name = profile.name().to_string();
        let mut learning = self.learning.lock();
        self.profile.store(Arc::new(profile));
        if learning.store.profile() != name {
            learning.store.switch_profile(&name);
        }
        rebase(&self.profile.load(), &mut learning.store, self.unix_now());
        learning.windows.clear();
        learning.all_changed();
    }

    pub fn profile(&self) -> Arc<CompiledProfile> {
        self.profile.load_full()
    }

    pub fn options(&self) -> &PolicyOptions {
        &self.options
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
        self.pid_scope.store(pid.map_or(NO_PID, u64::from), Ordering::Release);
    }

    /// Decides what to do with an outbound first-flight packet.
    ///
    /// * TLS/HTTP: scope → rule enabled & port → host → exclude → targeted
    ///   (lists / all / auto-listed) → level (learned, auto) → Desync.
    ///   Non-targeted hosts are tracked as `Observing` when auto-hostlist is
    ///   on. A packet whose flow+seq was already seen is a retransmission:
    ///   the second one of a connection counts as a failure (if
    ///   `retransmit-is-failure`) and, if that escalates the host, the *new*
    ///   level is used right away.
    /// * QUIC: action pass → Pass; block → Drop for targeted hosts (or all
    ///   when targets.all, also when SNI is unknown); desync → Desync.
    /// * TLS, HTTP and QUIC destinations in the IP sets are targeted when the
    ///   name is missing or matches no list (an excluded name still passes).
    /// * DiscordVoice/Stun: voice rule enabled + sub-flag + port + scope →
    ///   Desync(voice strategy).
    /// * DNS/Unknown → Pass (DNS is handled via [`Policy::dns_should_redirect`]).
    pub fn decide(&self, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let profile = self.profile.load();
        if !self.in_scope(&profile, meta) {
            return Decision::Pass(PassReason::OutOfScope);
        }
        let remote = meta.flow.remote.ip();
        if is_local_destination(remote) && !profile.ips.contains(remote) {
            return Decision::Pass(PassReason::LocalDestination);
        }
        match l7 {
            L7::Tls(_) => self.decide_tcp(&profile, RuleKind::Tls, meta, l7),
            L7::Http(_) => self.decide_tcp(&profile, RuleKind::Http, meta, l7),
            L7::Quic(_) => self.decide_quic(&profile, meta, l7),
            L7::DiscordVoice | L7::Stun => self.decide_voice(&profile, meta, l7),
            L7::Dns(_) => Decision::Pass(PassReason::RuleDisabled),
            L7::Unknown => Decision::Pass(PassReason::NoHost),
        }
    }

    /// Feeds an observation for `flow` (normalized, local = this host).
    /// Unknown flows are ignored (returns empty).
    pub fn on_signal(&self, flow: &FlowKey, signal: Signal, now: Instant) -> Vec<Outcome> {
        let profile = self.profile.load();
        let auto = &profile.profile.auto;
        let mut flows = self.flows.lock();
        if signal == Signal::Closed {
            flows.remove(flow);
            return Vec::new();
        }
        let Some(state) = flows.get_mut(flow) else { return Vec::new() };
        state.last_seen = now;
        if state.resolved {
            return Vec::new();
        }
        // A fake answered the server's ServerHello (proven by its echo).
        let mut reached = false;
        // A TTL-limited fake got (or most likely got) to the server: the
        // hop estimate is lowered below this TTL.
        let mut calibrate = None;
        let verdict: Result<(), (String, Evidence)> = if let Some(confirm) = state.confirm.as_mut() {
            // Answered; waiting for enough data to call it a success.
            match signal {
                Signal::ClientData => {
                    confirm.client_data(now);
                    return Vec::new();
                }
                Signal::Data { seq, len, fin, push } => {
                    confirm.advance(seq, len, push, now);
                    if confirm.progress >= auto.success_bytes {
                        Ok(())
                    } else if !fin {
                        return Vec::new();
                    } else if confirm.waiting() {
                        // The server hung up on the client's first data
                        // after the answer (the end of its handshake, its
                        // request) without a word: no healthy server does.
                        Err((format!("closed after {} bytes without an answer", confirm.progress), Evidence::Stall))
                    } else {
                        // The server closed below success-bytes. A short
                        // exchange it ends (an API call, `Connection:
                        // close`) looks the same as a handshake a fake broke
                        // that it ends without an alert: no verdict, never a
                        // success that would pin a level that breaks it.
                        state.resolved = true;
                        return Vec::new();
                    }
                }
                Signal::Alert => {
                    let (reason, evidence, ttl) = alert_verdict(state);
                    calibrate = ttl;
                    Err((reason, evidence))
                }
                Signal::Reset if auto.reset_is_failure => {
                    Err((format!("connection reset after {} bytes", confirm.progress), Evidence::Stall))
                }
                Signal::Reset | Signal::ClientClosed => {
                    state.resolved = true;
                    return Vec::new();
                }
                _ => return Vec::new(),
            }
        } else {
            match (&signal, state.rule) {
                (Signal::ServerHello { session_id, tls12 }, RuleKind::Tls) => {
                    match session_id.and_then(|echo| state.answered_fake(echo)) {
                        Some(fake) => {
                            reached = true;
                            calibrate = fake.ttl;
                            let reason = match fake.ttl {
                                Some(ttl) => format!("fake reached the server (ttl {ttl})"),
                                None => "fake reached the server".to_string(),
                            };
                            // A TTL-limited fake got too far: the TTL was
                            // wrong, whatever other fooling it carried.
                            let evidence = if fake.ttl.is_some() { Evidence::Calibration } else { Evidence::Strong };
                            Err((reason, evidence))
                        }
                        None if auto.success_bytes > 0 && !state.observing() => {
                            // A TLS 1.2 server that echoes the client's
                            // own session id resumes the session: it sent
                            // its Finished first and owes the client's
                            // nothing.
                            let resumed =
                                session_id.is_some_and(|echo| !echo.is_empty() && state.session_id == Some(echo));
                            state.confirm = Some(Confirm::new(now).tls12(*tls12 && !resumed));
                            return Vec::new();
                        }
                        None => Ok(()),
                    }
                }
                (Signal::HttpResponse { status, location }, RuleKind::Http) => {
                    // Flows carry the learning key (`host#rule`); compare sites
                    // by the plain host.
                    let host = state.host.as_deref().map(rules::host_of);
                    match blockpage::classify_response(*status, location.as_deref(), host) {
                        Some(blocked) if blocked.redirect => Err((blocked.reason, Evidence::Redirect)),
                        Some(blocked) => Err((blocked.reason, Evidence::Strong)),
                        None => Ok(()),
                    }
                }
                (Signal::Reset, _) if auto.reset_is_failure => {
                    Err(("connection reset by peer".into(), Evidence::Strong))
                }
                (Signal::Reset, _) => {
                    state.resolved = true;
                    return Vec::new();
                }
                (Signal::Alert, RuleKind::Tls) if !state.observing() => {
                    let (reason, evidence, ttl) = alert_verdict(state);
                    calibrate = ttl;
                    Err((reason, evidence))
                }
                (Signal::Alert, RuleKind::Tls) => {
                    // The server rejected a hello nothing touched: it is
                    // reachable, and what it dislikes is no censorship.
                    state.resolved = true;
                    return Vec::new();
                }
                // A ServerHello on an HTTP flow or a response on a TLS flow says
                // nothing about the request fastdpi touched; data before the
                // answer and a client closing before it are left to the
                // handshake timeout.
                _ => return Vec::new(),
            }
        };
        state.resolved = true;
        let snapshot = state.clone();
        let host = snapshot.host.as_deref().map_or("?", rules::host_of);
        if reached {
            self.fakes_reached.fetch_add(1, Ordering::Relaxed);
        }
        match calibrate {
            Some(ttl) => {
                let estimate = self.hops.lock().fake_reached(flow.remote.ip(), ttl);
                tracing::info!(
                    host,
                    remote = %flow.remote.ip(),
                    ttl,
                    hops = ?estimate,
                    "a fake reached the server: later fakes to it get a lower TTL"
                );
            }
            None if reached => tracing::info!(host, remote = %flow.remote.ip(), "a fake reached the server"),
            None => {}
        }
        let mut learning = self.learning.lock();
        match verdict {
            Ok(()) => self.record_success(&mut learning, &snapshot, now),
            Err(_) if snapshot.failed_at_level == Some(snapshot.failure_level()) => Vec::new(),
            Err((reason, evidence)) => {
                self.record_failure(&profile, &mut learning, &snapshot, flow, &reason, evidence, now)
            }
        }
    }

    /// Remembers the fake hellos the engine sent on `flow` (from
    /// [`fastdpi_desync::plan_packet`]), so that a ServerHello answering
    /// one of them is recognised. Call it after [`Policy::decide`].
    pub fn note_fakes(&self, flow: &FlowKey, fakes: &[FakeHello]) {
        if fakes.is_empty() {
            return;
        }
        let mut flows = self.flows.lock();
        let Some(state) = flows.get_mut(flow).filter(|s| !s.resolved) else { return };
        for fake in fakes {
            if !state.fakes.contains(fake) {
                if state.fakes.len() >= MAX_FAKES {
                    state.fakes.remove(0);
                }
                state.fakes.push(*fake);
            }
        }
    }

    /// Periodic maintenance (call ~1/s): handshake timeouts → failures,
    /// flow expiry, and once a minute the decay rules (see [`decay`]),
    /// whose changes are logged and collected for
    /// [`Policy::take_decay_events`].
    ///
    /// Also returns outcomes that `decide` produced for retransmissions.
    pub fn tick(&self, now: Instant) -> Vec<Outcome> {
        let profile = self.profile.load();
        let mut flows = self.flows.lock();
        let mut stalled = Vec::new();
        for (key, state) in flows.iter_mut() {
            if state.resolved {
                continue;
            }
            let since = |at: Instant| now.saturating_duration_since(at);
            let failure = match &state.confirm {
                None if since(state.hello_at) >= self.options.handshake_timeout => match state.rule {
                    RuleKind::Tls => Some(("no answer (timeout)".to_string(), Evidence::Strong)),
                    RuleKind::Http if state.observing() => {
                        // Sent unchanged and not answered yet: a long
                        // poll as likely as a block (see `Unanswered`).
                        state.resolved = true;
                        None
                    }
                    RuleKind::Http => Some(("no response head (timeout)".to_string(), Evidence::Unanswered)),
                },
                Some(c)
                    if c.stall_clock().is_some_and(|at| {
                        let limit = if c.stuck_in_handshake() {
                            self.options.handshake_timeout
                        } else {
                            self.options.stall_timeout
                        };
                        since(at) >= limit
                    }) =>
                {
                    Some((format!("stalled after {} bytes", c.progress), Evidence::Stall))
                }
                Some(c) if since(c.since) >= self.options.confirm_timeout => {
                    // Still receiving, just slowly: no verdict.
                    state.resolved = true;
                    None
                }
                _ => None,
            };
            if let Some((reason, evidence)) = failure {
                state.resolved = true;
                if evidence == Evidence::Stall {
                    self.stalls.fetch_add(1, Ordering::Relaxed);
                }
                if state.failed_at_level != Some(state.failure_level()) {
                    stalled.push((*key, state.clone(), reason, evidence));
                }
            }
        }
        flows.expire(now, self.options.flow_ttl);
        drop(flows);

        let mut learning = self.learning.lock();
        learning.outage.expire(now);
        let mut outcomes = std::mem::take(&mut learning.pending);
        for (key, state, reason, evidence) in stalled {
            outcomes.extend(self.record_failure(&profile, &mut learning, &state, &key, &reason, evidence, now));
        }
        let window = Duration::from_secs(profile.profile.auto.window);
        learning.windows.retain(|_, w| now.saturating_duration_since(w.since) <= window);
        if learning.maintained_at.is_none_or(|at| now.saturating_duration_since(at) >= MAINTENANCE_INTERVAL) {
            learning.maintained_at = Some(now);
            self.apply_decay(&profile, &mut learning, now);
            let longest = profile.profile.auto.dwell.saturating_mul(1 << decay::MAX_BACKOFF);
            let memory = RUN_MEMORY.max(Duration::from_secs(longest));
            learning.runs.retain(|_, run| now.saturating_duration_since(run.at) <= memory);
        }
        outcomes
    }

    fn apply_decay(&self, profile: &CompiledProfile, learning: &mut Learning, now: Instant) {
        let rules = DecayRules::from_config(&profile.profile.auto);
        let events = learning.store.maintain(self.unix_now(), &rules);
        for event in &events {
            learning.level_changed(event.host(), now, false);
            match event {
                DecayEvent::Deescalated { host, from, to } => {
                    self.deescalations.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(host = %host, from, to, "quiet period without failures: level lowered");
                    // The lower level stands for the strategy there now.
                    if let Some(mut entry) = learning.store.get(host).cloned()
                        && let Some(chain) = entry.strategy.as_ref().map(|s| s.chain)
                    {
                        let strategy = profile.learned_chain(chain, host).and_then(|c| c.get(*to));
                        entry.strategy = strategy.map(|s| LearnedStrategy::new(chain, s));
                        let decay = learning.store.decay(host).copied().unwrap_or_default();
                        learning.store.upsert_with(entry, decay);
                    }
                }
                DecayEvent::Unlisted { host } => {
                    self.unlisted.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(host = %host, "no failures for a while: removed from the automatic host list");
                }
                DecayEvent::Forgotten { host, stale } => {
                    self.forgotten.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(host = %host, stale, "learned entry forgotten");
                }
            }
        }
        learning.decay_events.extend(events);
        let excess = learning.decay_events.len().saturating_sub(MAX_DECAY_EVENTS);
        learning.decay_events.drain(..excess);
    }

    /// Changes made by decay since the last call (oldest first, at most
    /// the latest 1024). Decay runs inside [`Policy::tick`].
    pub fn take_decay_events(&self) -> Vec<DecayEvent> {
        std::mem::take(&mut self.learning.lock().decay_events)
    }

    /// An inbound SYN-ACK of `flow` (`local` is the client) with sequence
    /// number `seq`, acknowledging `ack`, received with `ttl`. Its TTL
    /// becomes the hop estimate for the server only once the client's first
    /// data segment confirms it ([`Policy::confirm_synack`]), so a forged
    /// SYN-ACK cannot steer the TTL of fakes (see `hops`).
    pub fn record_synack(&self, flow: &FlowKey, seq: u32, ack: u32, ttl: u8, now: Instant) {
        self.hops.lock().synack(*flow, seq, ack, ttl, now);
    }

    /// The client's first data segment of `flow` (its hello), with its
    /// `seq` and `ack`: when it answers the SYN-ACK recorded for the flow,
    /// that SYN-ACK's TTL sets the hop estimate. Call it before planning the
    /// hello. True when a SYN-ACK was confirmed.
    pub fn confirm_synack(&self, flow: &FlowKey, seq: u32, ack: u32, now: Instant) -> bool {
        self.hops.lock().confirm(flow, seq, ack, now)
    }

    /// Records the TTL of a SYN-ACK from `remote` that is known to be
    /// genuine, for auto-TTL. The engine goes through
    /// [`Policy::record_synack`] and [`Policy::confirm_synack`], which check
    /// that.
    pub fn record_synack_ttl(&self, remote: IpAddr, ttl: u8) {
        self.hops.lock().record(remote, ttl);
    }

    /// The operating system the last confirmed SYN-ACK from `remote` points
    /// to, if it says one (see [`server_os`]).
    pub fn server_os(&self, remote: IpAddr) -> Option<ServerOs> {
        self.hops.lock().os(remote)
    }

    /// Estimated hop count to `remote`: `initial - observed` where initial is
    /// the smallest of 64/128 that is >= observed, trusted up to 29 hops as
    /// GoodbyeDPI does, and kept below the TTL of any fake that reached the
    /// server. None if never seen or implausible.
    pub fn hops(&self, remote: IpAddr) -> Option<u8> {
        self.hops.lock().hops(remote)
    }

    /// The hop estimate of `remote`, and when there is none, that of a
    /// neighbouring address (its /24 or /48) as a guess, for
    /// [`fastdpi_desync::DesyncContext`]'s `hops` and `nearby_hops`. Voice
    /// and other UDP servers are seldom reached over TCP, which is where
    /// estimates come from; a neighbour's distance is a better guess for
    /// them than `advanced.fallback-ttl`.
    pub fn hop_estimate(&self, remote: IpAddr) -> (Option<u8>, Option<u8>) {
        let hops = self.hops.lock();
        match hops.hops(remote) {
            Some(known) => (Some(known), None),
            None => (None, hops.nearby(remote)),
        }
    }

    /// Whether a DNS query for `qname` should be redirected (dns.mode =
    /// redirect and, with only-targets, the name is targeted or auto-listed).
    pub fn dns_should_redirect(&self, qname: &str) -> bool {
        let profile = self.profile.load();
        let dns = &profile.profile.dns;
        if dns.mode != DnsMode::Redirect {
            return false;
        }
        if !dns.only_targets {
            return true;
        }
        let name = qname.trim_end_matches('.').to_ascii_lowercase();
        profile.hosts.matches(&name)
            || profile.rule_targets_name(&name)
            || (!profile.hosts.exclude.matches(&name) && self.is_auto_listed(&name))
    }

    pub fn learned(&self) -> Vec<LearnedEntry> {
        self.learning.lock().store.entries()
    }

    /// Learned entries with their decay state, sorted by host.
    pub fn learned_detailed(&self) -> Vec<(LearnedEntry, DecayState)> {
        self.learning.lock().store.detailed()
    }

    /// Forgets one host, its entries under every rule included, or with a
    /// learning key (`discord.com#discord`) only that entry; everything with
    /// None. Returns entries removed.
    pub fn forget(&self, host: Option<&str>) -> usize {
        let mut learning = self.learning.lock();
        match host {
            Some(target) => {
                let target = rules::normalize_key(target);
                learning.windows.retain(|key, _| !rules::forgets(&target, key));
                // Back to level 0: flows in flight tested the old level.
                let keys: Vec<String> = learning
                    .store
                    .entries()
                    .into_iter()
                    .map(|e| e.host)
                    .filter(|k| rules::forgets(&target, k))
                    .collect();
                let now = Instant::now();
                for key in &keys {
                    learning.level_changed(key, now, false);
                }
                learning.store.forget(&target)
            }
            None => {
                learning.windows.clear();
                learning.all_changed();
                learning.store.clear()
            }
        }
    }

    /// Persists learned state if it changed and `auto.learn` is on.
    /// Returns whether a write happened.
    pub fn save_learned(&self) -> Result<bool, PolicyError> {
        if !self.profile.load().profile.auto.learn {
            return Ok(false);
        }
        let mut learning = self.learning.lock();
        if !learning.store.is_dirty() {
            return Ok(false);
        }
        learning.store.save()?;
        Ok(learning.store.path().is_some())
    }

    pub fn stats(&self) -> PolicyStats {
        let tracked_flows = self.flows.lock().len();
        let learning = self.learning.lock();
        let entries = learning.store.entries();
        PolicyStats {
            tracked_flows,
            learned_hosts: entries.len(),
            auto_listed: entries.iter().filter(|e| e.auto_listed).count(),
            successes: self.successes.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            escalations: self.escalations.load(Ordering::Relaxed),
            restarts: self.restarts.load(Ordering::Relaxed),
            deescalations: self.deescalations.load(Ordering::Relaxed),
            unlisted: self.unlisted.load(Ordering::Relaxed),
            forgotten: self.forgotten.load(Ordering::Relaxed),
            fakes_reached: self.fakes_reached.load(Ordering::Relaxed),
            stalls: self.stalls.load(Ordering::Relaxed),
            outages: learning.outage.outages,
            learning_held: learning.outage.held(),
        }
    }

    /// Protocol of a tracked flow, if any (diagnostics).
    pub fn flow_protocol(&self, flow: &FlowKey) -> Option<Protocol> {
        self.flows.lock().get(flow).map(|f| f.protocol)
    }

    // ------------------------------------------------------------------
    // Decisions.
    // ------------------------------------------------------------------

    fn in_scope(&self, profile: &CompiledProfile, meta: &PacketMeta<'_>) -> bool {
        match self.pid_scope.load(Ordering::Acquire) {
            NO_PID => profile.app_in_scope(meta.app),
            pid => meta.pid.is_some_and(|p| u64::from(p) == pid),
        }
    }

    fn is_auto_listed(&self, host: &str) -> bool {
        self.learning.lock().auto_listed(host)
    }

    /// The name a TCP connection is judged by: the TLS server name or the
    /// HTTP Host header. A proxy-style HTTP request (`GET http://a/` with
    /// `Host: b`) names two hosts; the server goes by the request line (RFC
    /// 9112 §3.2.2) and DPI boxes mostly by the Host header, so the request
    /// is targeted when either name is, and judged by the targeted one.
    fn tcp_host<'a>(
        &self,
        profile: &CompiledProfile,
        kind: RuleKind,
        meta: &PacketMeta<'_>,
        l7: &'a L7,
    ) -> Option<&'a str> {
        let primary = l7.host();
        let L7::Http(request) = l7 else { return primary };
        let Some(target) = request.target_host.as_deref().filter(|&t| Some(t) != primary) else { return primary };
        let targeted = |name: &str| {
            !profile.hosts.exclude.matches(name)
                && (profile.select(kind, Some(name), meta.flow.remote.ip()).0.is_some()
                    || profile.hosts.include.matches(name)
                    || self.is_auto_listed(name))
        };
        if primary.is_none_or(|name| !targeted(name)) && targeted(target) { Some(target) } else { primary }
    }

    fn decide_tcp(&self, profile: &CompiledProfile, kind: RuleKind, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let host: Option<Arc<str>> = self.tcp_host(profile, kind, meta, l7).map(Arc::from);
        if let Some(strategy) = self.override_strategy.load_full() {
            return Decision::Desync { strategy, level: 0, host };
        }
        let rule = profile.rule(kind);
        if !rule.enabled || rule.chain.is_empty() || !rule.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        let (matched, chain) = profile.select(kind, host.as_deref(), meta.flow.remote.ip());
        // MD5-only fakes never go to a Windows server (see `server_os`).
        let windows = self.server_os(meta.flow.remote.ip()) == Some(ServerOs::Windows);
        let usable = |level: usize| if windows { server_os::level_for_windows(chain, level) } else { Some(level) };
        let Some(host) = host else {
            // Without a name there is nothing to learn; only `targets.all`,
            // the IP sets and rules matching the address reach such
            // connections.
            return if matched.is_some() || profile.hosts.all || profile.ips.contains(meta.flow.remote.ip()) {
                usable(0)
                    .map_or(Decision::Pass(PassReason::WindowsServer), |l| strategy_decision(chain[l].clone(), l, None))
            } else {
                Decision::Pass(PassReason::NoHost)
            };
        };
        if profile.hosts.exclude.matches(&host) {
            return Decision::Pass(PassReason::Excluded);
        }
        let p = &profile.profile;
        let listed = matched.is_some()
            || profile.hosts.all
            || profile.hosts.include.matches(&host)
            || profile.ips.contains(meta.flow.remote.ip());
        if !listed && !p.targets.auto_hostlist && !self.is_auto_listed(&host) {
            return Decision::Pass(PassReason::NotTargeted);
        }

        let mut flows = self.flows.lock();
        let mut learning = self.learning.lock();

        // A repeated first segment means the previous attempt got nowhere.
        // Once is not enough to say so: on a lossy link (Wi-Fi) a hello is
        // lost now and then, and two such losses within `auto.window`
        // would list or escalate a host nobody blocks. A hello lost twice
        // in a row is far less likely by chance, while a hello a DPI drops
        // is sent again and again, the second time about a second after
        // the first: soon enough to move the connection on in flight.
        if let Some(state) = flows.get_mut(&meta.flow)
            && state.rule == kind
            && !state.resolved
            && meta.tcp_seq.is_some()
            && state.first_seq == meta.tcp_seq
        {
            state.last_seen = meta.now;
            state.hello_at = meta.now;
            state.retransmissions = state.retransmissions.saturating_add(1);
            if p.auto.retransmit_is_failure
                && state.retransmissions >= RETRANSMISSIONS_FOR_FAILURE
                && state.failed_at_level != Some(state.failure_level())
            {
                state.retransmissions = 0;
                state.failed_at_level = Some(state.failure_level());
                let snapshot = state.clone();
                let outcomes = self.record_failure(
                    profile,
                    &mut learning,
                    &snapshot,
                    &meta.flow,
                    "retransmission",
                    Evidence::Strong,
                    meta.now,
                );
                learning.pending.extend(outcomes);
            }
        }

        // Levels are learned per chain: under a rule, the key is `host#rule`,
        // and plain HTTP learns apart from TLS (`http:host`).
        let key = rules::protocol_key(rules::learning_key(&host, matched), kind);
        let targeted = listed || learning.auto_listed(&host);
        let entry = learning.store.get(&key);
        let (strategy, level) = if targeted {
            let learned = if p.auto.enabled { entry.map_or(0, |e| e.level) } else { 0 };
            let Some(level) = usable(learned.min(chain.len() - 1)) else {
                return Decision::Pass(PassReason::WindowsServer);
            };
            (Some(chain[level].clone()), Some(level))
        } else {
            (None, None)
        };
        let epoch = learning.epoch_of(&key);
        drop(learning);

        // Flows carry the learning key (`host#rule` under a rule); the
        // ClientHello in `l7` provides the real session id.
        self.track(&mut flows, meta, kind, l7, &key, strategy.clone(), level, epoch);
        match (strategy, level) {
            (Some(strategy), Some(level)) => strategy_decision(strategy, level, Some(host)),
            _ => Decision::Pass(PassReason::Observing),
        }
    }

    /// Creates or refreshes the flow entry for a first-flight packet.
    #[allow(clippy::too_many_arguments)]
    fn track(
        &self,
        flows: &mut FlowTable,
        meta: &PacketMeta<'_>,
        kind: RuleKind,
        l7: &L7,
        host: &Arc<str>,
        strategy: Option<Arc<Strategy>>,
        level: Option<usize>,
        epoch: u64,
    ) {
        let session_id = match l7 {
            L7::Tls(hello) => hello.session_id,
            _ => None,
        };
        if let Some(state) = flows.get_mut(&meta.flow) {
            // Same connection, still waiting: refresh what applies now (the
            // epoch stays the one it started with). A resolved flow seeing
            // a new first segment (HTTP keep-alive, or a reused port) starts
            // a new attempt below.
            let new_attempt = state.resolved && meta.tcp_seq != state.first_seq;
            if !new_attempt {
                state.strategy = strategy;
                state.level = level;
                state.last_seen = meta.now;
                state.session_id = session_id.or(state.session_id);
                return;
            }
        }
        let state = FlowState {
            protocol: l7.protocol(),
            rule: kind,
            host: Some(host.clone()),
            app: meta.app.map(str::to_string),
            strategy,
            level,
            epoch,
            first_seq: meta.tcp_seq,
            hello_at: meta.now,
            resolved: false,
            failed_at_level: None,
            retransmissions: 0,
            last_seen: meta.now,
            session_id,
            fakes: Vec::new(),
            confirm: None,
        };
        flows.insert(meta.flow, state, meta.now, self.options.flow_ttl);
    }

    fn decide_quic(&self, profile: &CompiledProfile, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let host: Option<Arc<str>> = l7.host().map(Arc::from);
        if self.override_strategy.load().is_some() {
            // While tuning TCP strategies, keep the browser off HTTP/3.
            return Decision::Drop { host };
        }
        let quic = &profile.profile.quic;
        let rule = profile.rules.find(host.as_deref(), meta.flow.remote.ip());
        let (action, strategy) = profile.quic_for(rule);
        if !quic.enabled || action == QuicAction::Pass || !quic.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        // A rule matching the name or the address targets the connection.
        let by_ip = || rule.is_some() || profile.ips.contains(meta.flow.remote.ip());
        let targeted = match &host {
            Some(h) if profile.hosts.exclude.matches(h) => return Decision::Pass(PassReason::Excluded),
            Some(h) => profile.hosts.all || profile.hosts.include.matches(h) || by_ip() || self.is_auto_listed(h),
            None => profile.hosts.all || by_ip(),
        };
        if !targeted {
            return Decision::Pass(if host.is_some() { PassReason::NotTargeted } else { PassReason::NoHost });
        }
        match action {
            QuicAction::Block => Decision::Drop { host },
            _ => strategy_decision(strategy, 0, host),
        }
    }

    fn decide_voice(&self, profile: &CompiledProfile, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let voice = &profile.profile.voice;
        let wanted = match l7 {
            L7::DiscordVoice => voice.discord,
            L7::Stun => voice.stun,
            _ => false,
        };
        if !voice.enabled || !wanted || !voice.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        strategy_decision(profile.voice_strategy.clone(), 0, None)
    }

    // ------------------------------------------------------------------
    // Learning.
    // ------------------------------------------------------------------

    /// `host` is the flow's host name (or its learning key, see [`rules`]),
    /// or the remote address for flows without one.
    fn outcome(state: &FlowState, host: String, kind: OutcomeKind) -> Outcome {
        Outcome {
            host: rules::host_of(&host).to_string(),
            app: state.app.clone(),
            strategy: state.strategy.as_ref().map(|s| s.to_string()),
            level: state.level,
            kind,
        }
    }

    fn record_success(&self, learning: &mut Learning, state: &FlowState, now: Instant) -> Vec<Outcome> {
        let Some(host) = state.host.as_deref() else { return Vec::new() };
        learning.outage.success(rules::host_of(host), now);
        learning.windows.remove(host);
        if state.observing() {
            // The host works without help: nothing to report or learn.
            return Vec::new();
        }
        self.successes.fetch_add(1, Ordering::Relaxed);
        let fresh = state.epoch == learning.epoch_of(host);
        if let Some(mut entry) = learning.store.get(host).cloned() {
            let mut decay = learning.store.decay(host).copied().unwrap_or_default();
            let now = self.unix_now();
            entry.successes = entry.successes.saturating_add(1);
            entry.failures = 0;
            entry.last_success = Some(now);
            entry.updated = now;
            // Only a success at (or below) the current level shows that the
            // current level is enough.
            if state.level.is_some_and(|l| l <= entry.level) {
                decay.streak = decay.streak.saturating_add(1);
                // Something works: the next climb need not be slower.
                decay.restarts = 0;
            }
            // An entry written before levels kept their strategy learns it
            // from a connection that started at its level.
            if entry.strategy.is_none()
                && fresh
                && state.level == Some(entry.level)
                && let Some(strategy) = &state.strategy
            {
                entry.strategy = Some(LearnedStrategy::new(state.rule, strategy));
            }
            learning.store.upsert_with(entry, decay);
        }
        vec![Self::outcome(state, host.to_string(), OutcomeKind::Success)]
    }

    /// Counts a failure for the flow's host and escalates or auto-lists it
    /// once `auto.fail-threshold` failures happened within `auto.window`
    /// (auto-listing also needs one failure that is not a redirect).
    ///
    /// Escalating needs fresh evidence: only flows started at the host's
    /// current level after it got there (or was auto-listed) count, and the
    /// host must have stayed `auto.dwell` seconds on the level (doubled per
    /// restart) before a failure moves it on. When the last level fails like that, the host
    /// starts over at level 0.
    ///
    /// Hosts on probation skip the threshold: a host that fails right below
    /// the level it was de-escalated from goes straight back to it, and an
    /// expired auto-listed host is listed again on its first failure (see
    /// [`decay`]).
    #[allow(clippy::too_many_arguments)]
    fn record_failure(
        &self,
        profile: &CompiledProfile,
        learning: &mut Learning,
        state: &FlowState,
        flow: &FlowKey,
        reason: &str,
        evidence: Evidence,
        now: Instant,
    ) -> Vec<Outcome> {
        self.failures.fetch_add(1, Ordering::Relaxed);
        let label = state.host.as_deref().map_or_else(|| flow.remote.ip().to_string(), str::to_string);
        let mut outcomes = vec![Self::outcome(state, label, OutcomeKind::Failure { reason: reason.to_string() })];
        let Some(host) = state.host.as_deref() else { return outcomes };
        if evidence != Evidence::Calibration {
            match learning.outage.failure(rules::host_of(host), now) {
                outage::Verdict::Learn => {}
                outage::Verdict::Held => return outcomes,
                outage::Verdict::Started => {
                    // Failures counted before it showed were the outage's.
                    learning.windows.clear();
                    return outcomes;
                }
            }
        }
        let p = &profile.profile;
        let observing = state.observing();
        if observing && !p.targets.auto_hostlist {
            return outcomes;
        }
        if !observing && !p.auto.enabled {
            return outcomes;
        }
        if evidence == Evidence::Calibration {
            // The flow is resolved and its server's estimate lowered (see
            // `on_signal`); the strategy keeps its level.
            return outcomes;
        }
        if state.epoch != learning.epoch_of(host) {
            // The host's level changed since this flow started (another
            // flow escalated it, decay lowered it, the chain changed): the
            // flow tested another level. That includes a flow moved up by a
            // retransmission: the DPI may already have flagged it at the
            // level it started at, so its failure says nothing about the
            // new one. Likewise a flow that started while the host was only
            // observed and failed after it was auto-listed (desynced from a
            // retransmission on, or not at all): it says nothing about
            // level 0.
            return outcomes;
        }

        let chain = profile.chain_for(state.rule, host);
        let chain_len = chain.len().max(1);
        let pin = |level: usize| chain.get(level).map(|s| LearnedStrategy::new(state.rule, s));
        let entry = learning.store.get(host).cloned();
        let mut decay = learning.store.decay(host).copied().unwrap_or_default();
        let current = entry.as_ref().map_or(0, |e| e.level).min(chain_len - 1);
        // A Windows server skipped the host's level for a higher one (see
        // `server_os`): the flow failed there, so it moves on from there.
        let current = state.level.filter(|&l| l > current && l < chain_len).unwrap_or(current);
        let unix = self.unix_now();

        // Probation after a de-escalation: back to the proven level at once.
        if !observing
            && state.level == Some(current)
            && let Some(mut entry) = entry.clone()
            && let Some(to) = decay.proven.map(|proven| proven.min(chain_len - 1))
            && to > current
        {
            learning.windows.remove(host);
            learning.level_changed(host, now, true);
            entry.level = to;
            entry.strategy = pin(to);
            entry.failures = 0;
            entry.last_failure = Some(unix);
            entry.updated = unix;
            decay.proven = None;
            decay.probe_failed(unix);
            learning.store.upsert_with(entry, decay);
            self.escalations.fetch_add(1, Ordering::Relaxed);
            outcomes.push(Self::outcome(state, host.to_string(), OutcomeKind::Escalated { from: current, to }));
            return outcomes;
        }
        // Probation after expiry: listed again at once (redirects never list).
        if observing
            && evidence == Evidence::Strong
            && decay.was_listed
            && let Some(mut entry) = entry.clone()
            && !entry.auto_listed
        {
            learning.windows.remove(host);
            // Only connections started from now on test its level.
            learning.level_changed(host, now, false);
            entry.auto_listed = true;
            entry.failures = 0;
            entry.last_failure = Some(unix);
            entry.updated = unix;
            decay.was_listed = false;
            decay.probe_failed(unix);
            learning.store.upsert_with(entry, decay);
            outcomes.push(Self::outcome(state, host.to_string(), OutcomeKind::AutoListed));
            return outcomes;
        }

        let window = Duration::from_secs(p.auto.window);
        let fresh = FailWindow { count: 0, strong: 0, since: now };
        let w = learning.windows.entry(host.to_string()).or_insert(fresh);
        if now.saturating_duration_since(w.since) > window {
            *w = fresh;
        }
        w.count += 1;
        w.strong += u32::from(evidence == Evidence::Strong);
        let (count, strong) = (w.count, w.strong);
        let reached = count >= p.auto.fail_threshold.max(1);

        if observing {
            if reached && strong > 0 && !entry.as_ref().is_some_and(|e| e.auto_listed) {
                learning.windows.remove(host);
                // A fresh epoch: failures of connections started while the
                // host was only observed never count towards escalating
                // it. No dwell: it is new on the list, not on a level.
                learning.level_changed(host, now, false);
                decay.was_listed = false;
                decay.restart(unix);
                learning.store.upsert_with(
                    LearnedEntry {
                        host: host.to_string(),
                        level: entry.as_ref().map_or(0, |e| e.level),
                        auto_listed: true,
                        successes: entry.as_ref().map_or(0, |e| e.successes),
                        failures: 0,
                        last_success: entry.as_ref().and_then(|e| e.last_success),
                        last_failure: Some(unix),
                        updated: unix,
                        strategy: entry.as_ref().and_then(|e| e.strategy.clone()),
                    },
                    decay,
                );
                outcomes.push(Self::outcome(state, host.to_string(), OutcomeKind::AutoListed));
            }
            return outcomes;
        }

        // Failures before the dwell is over count, but only one after it
        // moves the host on: a burst of connections that all failed within
        // a moment climbs one level, not the chain.
        let dwell = Duration::from_secs(decay.dwell(p.auto.dwell));
        let moves = reached && learning.dwelt(host, now, dwell);
        let escalate = moves && current + 1 < chain_len;
        // The last level failed like the others: the chain is used up.
        let restart = moves && !escalate && chain_len > 1;
        if !escalate && !restart && entry.is_none() {
            // Below the threshold: keep the count in memory only.
            return outcomes;
        }
        let mut entry = entry.unwrap_or(LearnedEntry {
            host: host.to_string(),
            level: 0,
            auto_listed: false,
            successes: 0,
            failures: 0,
            last_success: None,
            last_failure: None,
            updated: unix,
            strategy: None,
        });
        entry.failures = count;
        entry.last_failure = Some(unix);
        entry.updated = unix;
        decay.streak = 0;
        if escalate || restart {
            let to = if escalate { current + 1 } else { 0 };
            learning.windows.remove(host);
            learning.level_changed(host, now, true);
            entry.level = to;
            entry.strategy = pin(to);
            entry.failures = 0;
            decay.proven = None;
            decay.restart(unix);
            self.escalations.fetch_add(1, Ordering::Relaxed);
            if restart {
                // Each restart doubles the dwell: a host nothing works for
                // is retried ever more slowly, never left on a level that
                // keeps failing.
                decay.restarts = decay.restarts.saturating_add(1).min(decay::MAX_BACKOFF);
                self.restarts.fetch_add(1, Ordering::Relaxed);
                tracing::info!(host, from = current, "every level of the chain failed: starting over at level 0");
            }
            outcomes.push(Self::outcome(state, host.to_string(), OutcomeKind::Escalated { from: current, to }));
        }
        learning.store.upsert_with(entry, decay);
        outcomes
    }
}

/// Moves every learned level to where its strategy is in `profile`'s
/// chains: it stays when the chain still has the strategy at that level,
/// follows it when it moved, and starts again at level 0 when it is gone.
/// A moved or reset level forgets its proven level, which indexed the old
/// chain. Entries without a strategy (written before levels kept one) and
/// entries of rules the profile does not have are left alone.
fn rebase(profile: &CompiledProfile, store: &mut LearnedStore, unix: u64) {
    // Chains as text, by rule label and kind.
    let mut texts: HashMap<(Option<String>, RuleKind), Vec<String>> = HashMap::new();
    store.update_each(|entry, decay| {
        let Some(pin) = entry.strategy.clone() else { return false };
        let Some(chain) = profile.learned_chain(pin.chain, &entry.host) else { return false };
        let label = rules::rule_of(&entry.host).map(str::to_string);
        let texts = texts.entry((label, pin.chain)).or_insert_with(|| chain.iter().map(ToString::to_string).collect());
        if texts.get(entry.level) == Some(&pin.text) {
            return false;
        }
        let (host, from) = (entry.host.as_str(), entry.level);
        match texts.iter().position(|t| *t == pin.text) {
            Some(to) => {
                tracing::info!(host, from, to, strategy = %pin.text, "the learned strategy moved in its chain: the level follows it");
                entry.level = to;
            }
            None => {
                tracing::info!(host, from, strategy = %pin.text, "the learned strategy left its chain: back to level 0");
                entry.level = 0;
                entry.strategy = chain.first().map(|s| LearnedStrategy::new(pin.chain, s));
                decay.restart(unix);
                decay.restarts = 0;
            }
        }
        decay.proven = None;
        entry.failures = 0;
        entry.updated = unix;
        true
    });
}

/// Convenience: compile + learned store from disk in one call.
pub fn load_policy(profile: &Profile, paths: &Paths, options: PolicyOptions) -> Result<Policy, PolicyError> {
    let compiled = CompiledProfile::compile(profile, paths)?;
    let learned = LearnedStore::load(&paths.learned_file(), &profile.name)?;
    Ok(Policy::new(compiled, learned, options))
}

#[cfg(test)]
mod tests;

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
//!   [`Evidence::Unanswered`]; a connection the client closes before the
//!   answer is let go instead, unless its first flight was retransmitted);
//!   for plain HTTP, a 451 or a redirect that
//!   looks like a block page (see `blockpage`); a ServerHello that answers
//!   one of the *fakes* (it echoes the fake's session id, see
//!   [`fastdpi_desync::Plan`]): the fake reached the server, and when its
//!   TTL should have stopped it (with or without other fooling), the hop
//!   estimate for that address is lowered below that TTL instead of
//!   escalating ([`Policy::hops`]); a plaintext TLS alert from the server
//!   after a desync ([`Signal::Alert`]), which is how a TLS 1.2 server that
//!   took a fake for the hello shows it (its session id echo cannot). Only
//!   the echo is proof enough to lower the estimate, which every host on
//!   the address shares; an alert is a failure like any other.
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
use fastdpi_config::{DnsMode, Paths, Profile};
use fastdpi_desync::Strategy;
use fastdpi_packet::FlowKey;
use fastdpi_proto::Protocol;
use flows::FlowTable;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

mod apps;
pub mod blockpage;
mod compile;
pub mod decay;
mod decide;
mod escalation;
pub mod filter;
mod flows;
mod hops;
pub mod ipset;
pub mod learned;
mod learning;
mod outage;
pub mod psl;
pub mod rules;
pub mod server_os;
mod signals;

pub use compile::{CompiledProfile, CompiledRule};
pub use decay::{DecayEvent, DecayRules, DecayState};
pub use decide::{Decision, PacketMeta, PassReason, is_local_destination};
pub use filter::KernelFilters;
pub use flows::RuleKind;
pub use ipset::IpSet;
pub use learned::{LearnedEntry, LearnedStore, LearnedStrategy};
pub use server_os::ServerOs;
pub use signals::{Outcome, OutcomeKind, Signal};

use compile::{add_patterns, load_list, parse_strategy};
use escalation::Evidence;
use learning::{Learning, rebase};
// The unit tests (`tests.rs`) take these from the crate root too.
#[cfg(test)]
use {fastdpi_config::StrategySpec, fastdpi_desync::FakeHello, fastdpi_proto::L7};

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
    /// No ServerHello/RST within this time after the last ClientHello →
    /// failure. Longer than [`Self::flight_timeout`]: a blackholing DPI
    /// never answers at all, while a slow server does, late (in the field a
    /// site the ISP slows down took 7 to 9 s at every level), and blaming
    /// it moves it up its chain for nothing. Resets and hellos sent a third time
    /// count as they come, whatever this is.
    pub handshake_timeout: Duration,
    /// A server stopped in the middle of its handshake flight before the
    /// client sent anything, or a TLS 1.2 server that did not answer the
    /// client's Finished, fails after this (see
    /// `Confirm::stuck_in_handshake`): the server is there and talking,
    /// so slowness explains a stop mid-flight far less than silence.
    pub flight_timeout: Duration,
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
    /// after `flight_timeout` instead.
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
            handshake_timeout: Duration::from_secs(10),
            flight_timeout: Duration::from_secs(5),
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
    override_strategy: ArcSwapOption<Override>,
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

/// How a strategy set with [`Policy::set_override`] meets the servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideMode {
    /// On every server, MD5-only fakes included: `fastdpi run --strategy`,
    /// which warns about them.
    Forced,
    /// As a level of a chain in auto mode: a strategy with MD5-only fakes
    /// goes only to a server known to be Unix, and the first flight to any
    /// other passes untouched ([`PassReason::NotUnixServer`], see
    /// [`server_os`]). The tuner tries its candidates this way, so it
    /// judges them (on the sites to unblock and on the control sites) as
    /// the engine would use them.
    Gated,
}

/// A strategy set with [`Policy::set_override`].
#[derive(Debug)]
struct Override {
    strategy: Arc<Strategy>,
    mode: OverrideMode,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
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
    /// `mode` says whether MD5-only fakes are kept from servers that are not
    /// known to be Unix (see [`OverrideMode`]).
    pub fn set_override(&self, strategy: Option<Strategy>, mode: OverrideMode) {
        self.override_strategy.store(strategy.map(|s| Arc::new(Override { strategy: Arc::new(s), mode })));
    }

    /// Tuner support: restrict the scope to a single PID (in addition to the
    /// profile scope being ignored). `None` restores the profile scope.
    pub fn set_pid_scope(&self, pid: Option<u32>) {
        self.pid_scope.store(pid.map_or(NO_PID, u64::from), Ordering::Release);
    }

    /// Stops tracking `flow`: what happens to it says nothing about the
    /// level [`Policy::decide`] chose, so it neither succeeds nor fails
    /// (for a connection a plugin dropped, sent unchanged or desynced with
    /// its own strategy). A later first flight on it is tracked again.
    pub fn untrack(&self, flow: &FlowKey) {
        self.flows.lock().remove(flow);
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

    /// Whether a DNS query for `qname` should be redirected, or answered
    /// over DNS-over-HTTPS (dns.mode = redirect or doh and, with
    /// only-targets, the name is targeted or auto-listed).
    pub fn dns_should_redirect(&self, qname: &str) -> bool {
        let profile = self.profile.load();
        let dns = &profile.profile.dns;
        if dns.mode == DnsMode::Off {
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
                learning.forget_changes(|key| !rules::forgets(&target, key));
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
}

/// Convenience: compile + learned store from disk in one call.
pub fn load_policy(profile: &Profile, paths: &Paths, options: PolicyOptions) -> Result<Policy, PolicyError> {
    let compiled = CompiledProfile::compile(profile, paths)?;
    let learned = LearnedStore::load(&paths.learned_file(), &profile.name)?;
    Ok(Policy::new(compiled, learned, options))
}

#[cfg(test)]
mod tests;

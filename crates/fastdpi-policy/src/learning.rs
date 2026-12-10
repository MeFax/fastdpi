//! In-memory auto-mode state ([`Learning`]), successes, decay and
//! [`rebase`]. Failures are in `escalation`; the persisted levels are the
//! [`LearnedStore`].

use crate::flows::FlowState;
use crate::{
    CompiledProfile, DecayEvent, DecayRules, DecayState, LearnedEntry, LearnedStore, LearnedStrategy, Outcome,
    OutcomeKind, Policy, RuleKind, decay, outage, rules,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// How often `tick` applies the decay rules.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// Decay events kept for [`Policy::take_decay_events`]; the oldest go first
/// when nobody collects them.
const MAX_DECAY_EVENTS: usize = 1024;

/// How long a level change is remembered in memory (beyond the longest
/// dwell). Far longer than a flow waits for its verdict.
const RUN_MEMORY: Duration = Duration::from_secs(600);

/// Changes kept in the [`Learning::journal`], at most: far more than the
/// sites an outage needs to show (see [`outage`]). The oldest go first.
const MAX_JOURNAL: usize = 256;

/// Mutable auto-mode state.
pub(crate) struct Learning {
    pub(crate) store: LearnedStore,
    /// Failures per host inside the current `auto.window`. Kept in memory
    /// only, so a single timeout never reaches the state file.
    pub(crate) windows: HashMap<String, FailWindow>,
    /// Outcomes produced inside `decide` (retransmissions), handed out by
    /// the next `tick`.
    pub(crate) pending: Vec<Outcome>,
    /// When `tick` last applied the decay rules.
    maintained_at: Option<Instant>,
    /// Changes made by decay, until [`Policy::take_decay_events`].
    pub(crate) decay_events: Vec<DecayEvent>,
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
    pub(crate) outage: outage::OutageGuard,
    /// What failures changed in the store within the last
    /// [`outage::WINDOW`], oldest first, with what each change replaced: an
    /// outage that shows undoes what its first failures taught (see
    /// [`Learning::undo_recent`]).
    journal: VecDeque<Change>,
}

/// A learned entry as a failure found it, before changing it.
#[derive(Debug, Clone)]
struct Change {
    at: Instant,
    key: String,
    /// The entry and its decay state; None when there was none.
    before: Option<(LearnedEntry, DecayState)>,
    /// The key's stay on its level (see [`Run`]).
    run: Option<Run>,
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
    pub(crate) fn new(store: LearnedStore) -> Self {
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
            journal: VecDeque::new(),
        }
    }

    /// Remembers `key`'s entry as it is, before a failure at `now` changes
    /// it, so that an outage showing soon after can undo the change.
    pub(crate) fn remember(&mut self, key: &str, now: Instant) {
        self.prune_journal(now);
        if self.journal.len() >= MAX_JOURNAL {
            self.journal.pop_front();
        }
        let before = self.store.get(key).cloned().map(|e| (e, self.store.decay(key).cloned().unwrap_or_default()));
        let run = self.runs.get(key).copied();
        self.journal.push_back(Change { at: now, key: key.to_string(), before, run });
    }

    /// Undoes what failures changed within [`outage::WINDOW`] before `now`,
    /// when an outage showed: they were the outage's failures. Every entry
    /// is restored as it was before its first such change (one a failure
    /// created is removed), and keeps its stay on its level; flows in
    /// flight tested the level undone and no longer count. Entries the
    /// store evicted to make room for new ones are not brought back.
    /// Returns the keys restored.
    pub(crate) fn undo_recent(&mut self, now: Instant) -> usize {
        self.prune_journal(now);
        let mut restored = HashSet::new();
        // Newest first: each key ends as its oldest change found it.
        while let Some(change) = self.journal.pop_back() {
            match change.before {
                Some((entry, decay)) => self.store.upsert_with(entry, decay),
                None => {
                    self.store.remove(&change.key);
                }
            }
            self.last_epoch += 1;
            let run = match change.run {
                Some(run) => Run { epoch: self.last_epoch, ..run },
                None => Run { epoch: self.last_epoch, at: now, dwell: false },
            };
            self.runs.insert(change.key.clone(), run);
            restored.insert(change.key);
        }
        restored.len()
    }

    /// Forgets the changes made to keys `keep` rejects: they were
    /// forgotten, nothing to undo there.
    pub(crate) fn forget_changes(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.journal.retain(|change| keep(&change.key));
    }

    fn prune_journal(&mut self, now: Instant) {
        while self.journal.front().is_some_and(|c| now.saturating_duration_since(c.at) > outage::WINDOW) {
            self.journal.pop_front();
        }
    }

    /// Whether `host` (a plain name) is auto-listed, by its TLS or its
    /// plain-HTTP connections: either targets it.
    pub(crate) fn auto_listed(&self, host: &str) -> bool {
        let listed = |key: &str| self.store.get(key).is_some_and(|e| e.auto_listed);
        listed(host) || listed(&format!("{}{host}", rules::HTTP_KEY_PREFIX))
    }

    /// The epoch of `host`'s current level.
    pub(crate) fn epoch_of(&self, host: &str) -> u64 {
        self.runs.get(host).map_or(self.base_epoch, |run| run.epoch)
    }

    /// Records that `host`'s level changed at `now`, or that it was
    /// auto-listed: flows started before tested another level, or none.
    /// `dwell` when it escalated.
    pub(crate) fn level_changed(&mut self, host: &str, now: Instant, dwell: bool) {
        self.last_epoch += 1;
        self.runs.insert(host.to_string(), Run { epoch: self.last_epoch, at: now, dwell });
    }

    /// Records that any level may have changed (another profile, or the
    /// whole store forgotten): every flow in flight tested an old one.
    pub(crate) fn all_changed(&mut self) {
        self.last_epoch += 1;
        self.base_epoch = self.last_epoch;
        self.runs.clear();
        // The store was switched, rebased or cleared: nothing to undo.
        self.journal.clear();
    }

    /// Whether `host` has stayed long enough on its level to move on:
    /// `dwell` since it escalated there.
    pub(crate) fn dwelt(&self, host: &str, now: Instant, dwell: Duration) -> bool {
        self.runs.get(host).is_none_or(|run| !run.dwell || now.saturating_duration_since(run.at) >= dwell)
    }

    /// Counts a failure of `host` at `now` in its `window`, which starts
    /// over when the last one ran out. `strong` when the failure is
    /// [`Evidence::Strong`](crate::Evidence::Strong). Returns the window.
    pub(crate) fn count_failure(&mut self, host: &str, strong: bool, now: Instant, window: Duration) -> FailWindow {
        let fresh = FailWindow { count: 0, strong: 0, since: now };
        let w = self.windows.entry(host.to_string()).or_insert(fresh);
        if now.saturating_duration_since(w.since) > window {
            *w = fresh;
        }
        w.count += 1;
        w.strong += u32::from(strong);
        *w
    }
}

/// Failures of a host inside its current `auto.window`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FailWindow {
    pub(crate) count: u32,
    /// Failures in `count` backed by more than a redirect.
    pub(crate) strong: u32,
    since: Instant,
}

impl Policy {
    /// `host` is the flow's host name (or its learning key, see [`rules`]),
    /// or the remote address for flows without one.
    pub(crate) fn outcome(state: &FlowState, host: String, kind: OutcomeKind) -> Outcome {
        Outcome {
            host: rules::host_of(&host).to_string(),
            app: state.app.clone(),
            strategy: state.strategy.as_ref().map(|s| s.to_string()),
            level: state.level,
            kind,
        }
    }

    pub(crate) fn record_success(&self, learning: &mut Learning, state: &FlowState, now: Instant) -> Vec<Outcome> {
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
            let mut decay = learning.store.decay(host).cloned().unwrap_or_default();
            let now = self.unix_now();
            entry.successes = entry.successes.saturating_add(1);
            entry.failures = 0;
            entry.last_success = Some(now);
            entry.updated = now;
            // Only a success at (or below) the current level shows that the
            // current level is enough. A server not known to be Unix gets
            // the level an MD5-only one is skipped to (see `server_os`): a
            // success there counts for the learned level it stood in for.
            let at = |level: Option<usize>| level.is_some_and(|l| l <= entry.level);
            if at(state.level) || at(state.learned_level) {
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

    /// The periodic part of [`Policy::tick`]: drops failure windows that
    /// ran out, and once every [`MAINTENANCE_INTERVAL`] applies the decay
    /// rules and forgets old level changes.
    pub(crate) fn maintain(&self, profile: &CompiledProfile, learning: &mut Learning, now: Instant) {
        let window = Duration::from_secs(profile.profile.auto.window);
        learning.windows.retain(|_, w| now.saturating_duration_since(w.since) <= window);
        if learning.maintained_at.is_none_or(|at| now.saturating_duration_since(at) >= MAINTENANCE_INTERVAL) {
            learning.maintained_at = Some(now);
            self.apply_decay(profile, learning, now);
            let longest = profile.profile.auto.dwell.saturating_mul(1 << decay::MAX_BACKOFF);
            let memory = RUN_MEMORY.max(Duration::from_secs(longest));
            learning.runs.retain(|_, run| now.saturating_duration_since(run.at) <= memory);
        }
    }

    fn apply_decay(&self, profile: &CompiledProfile, learning: &mut Learning, now: Instant) {
        let rules = DecayRules::from_config(&profile.profile.auto);
        // An entry of a rule the profile does not have keeps its level and
        // strategy: the level indexes nothing here, and `rebase` moves it
        // by its strategy when the rule comes back.
        let orphaned = |e: &LearnedEntry| {
            let kind = e.strategy.as_ref().map_or(RuleKind::Tls, |s| s.chain);
            profile.learned_chain(kind, &e.host).is_none()
        };
        let events = learning.store.maintain_holding(self.unix_now(), &rules, orphaned);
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
                        let decay = learning.store.decay(host).cloned().unwrap_or_default();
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
}

/// Moves every learned level to where its strategy is in `profile`'s
/// chains: it stays when the chain still has the strategy at that level,
/// follows it when it moved, and starts again at level 0 when it is gone.
/// The proven level follows its own strategy the same way, and is
/// forgotten when that strategy left the chain or is no longer above the
/// level, or when the level started again. A proven level whose strategy
/// is not known (files written before it was kept) stays while the level
/// stays and is forgotten when the level moves. Entries without a strategy
/// (written before levels kept one) and entries of rules the profile does
/// not have are left alone.
pub(crate) fn rebase(profile: &CompiledProfile, store: &mut LearnedStore, unix: u64) {
    // Chains as text, by rule label and kind.
    let mut texts: HashMap<(Option<String>, RuleKind), Vec<String>> = HashMap::new();
    store.update_each(|entry, decay| {
        let Some(pin) = entry.strategy.clone() else { return false };
        let Some(chain) = profile.learned_chain(pin.chain, &entry.host) else { return false };
        let label = rules::rule_of(&entry.host).map(str::to_string);
        let texts = texts.entry((label, pin.chain)).or_insert_with(|| chain.iter().map(ToString::to_string).collect());
        let position = |text: &str| texts.iter().position(|t| t == text);
        let stays = texts.get(entry.level) == Some(&pin.text);
        // Where the proven strategy is now; None when it is not known.
        let proven = decay.proven.and(decay.proven_strategy.as_deref()).map(position);
        if stays && proven.is_none_or(|to| to == decay.proven) {
            return false;
        }
        let (host, from) = (entry.host.as_str(), entry.level);
        let mut reset = false;
        if !stays {
            match position(&pin.text) {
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
                    reset = true;
                }
            }
            entry.failures = 0;
            entry.updated = unix;
        }
        match proven.flatten().filter(|&to| !reset && to > entry.level) {
            Some(to) => decay.proven = Some(to),
            None => decay.clear_proven(),
        }
        true
    });
}

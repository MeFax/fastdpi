//! [`Policy::record_failure`]: what a failure does to its host's level.
//!
//! A failure goes through three steps: [`learns_from`] decides whether it
//! may teach anything at all (an outage, auto mode off, a flow that tested
//! another level); [`transition`], a pure function, decides what it does
//! from what is known about the host; [`Policy::apply`] carries that out.

use crate::flows::FlowState;
use crate::learning::{FailWindow, Learning};
use crate::{
    CompiledProfile, DecayState, LearnedEntry, LearnedStrategy, Outcome, OutcomeKind, Policy, RuleKind, decay, outage,
    rules,
};
use fastdpi_desync::Strategy;
use fastdpi_packet::FlowKey;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// How much a failure says about censorship.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Evidence {
    /// No answer, a reset, a hello retransmitted twice or HTTP 451.
    Strong,
    /// A redirect that looks like a block page. Counts towards escalating a
    /// targeted host, but never auto-lists a host on its own: a redirect is
    /// the server's (or a shortener's) business far more often than the
    /// censor's.
    Redirect,
    /// A desynced connection that got stuck (or was reset) after the answer
    /// but before `auto.success-bytes` (see [`flows::Confirm::stall_clock`](crate::flows::Confirm::stall_clock)).
    /// Counts towards escalating, never auto-lists: it is read from a
    /// sample of the server's packets, weaker evidence than no answer at
    /// all.
    Stall,
    /// A TTL-limited fake (see [`FakeHello::ttl`](fastdpi_desync::FakeHello::ttl)) reached the server, as
    /// its echo in the ServerHello proves: the hop estimate was too high,
    /// not the strategy wrong. That holds when it carried other fooling
    /// too: `fake(ttl=auto, fooling=md5sig)` reaches a Windows server, which
    /// accepts MD5-signed segments, only when its TTL got too far. Reported,
    /// and the server's estimate is lowered, but it never escalates:
    /// escalating there moves a host off a working strategy (in Turkey,
    /// onto badseq fakes the DPI ignores). Once the estimate is below 3
    /// hops no TTL is trusted and the fakes are not TTL-limited any more,
    /// so a fake that still gets through counts as [`Evidence::Strong`].
    Calibration,
    /// A desynced plain-HTTP request without a response head within the
    /// timeout. A long poll or a slow upload looks just the same, while a
    /// request a DPI drops is retransmitted and one it blocks gets a reset
    /// or a block page. Counts towards escalating the host's HTTP level,
    /// never auto-lists; an observed request that goes unanswered says
    /// nothing at all.
    Unanswered,
}

/// What a failure that [`learns_from`] lets through does to its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transition {
    /// Counted in memory only: below the threshold with nothing learned
    /// yet, or an observed host that is not listed.
    Count,
    /// Written to the host's entry; the level stays.
    Record,
    /// Up the chain to level `to`.
    Escalate { to: usize },
    /// The last level failed like the others: the chain is used up, and
    /// the host starts over at level 0.
    Restart,
    /// Probation after a de-escalation: straight back to the proven level
    /// `to`, threshold and dwell skipped.
    Reinstate { to: usize },
    /// Probation after expiry: an expired auto-listed host is listed again
    /// on its first failure.
    Relist,
    /// An observed host failed often enough: it is auto-listed.
    AutoList,
}

/// A failure that counts, with what is known about its host.
struct Failure<'a> {
    host: &'a str,
    rule: RuleKind,
    /// The chain the host's level indexes.
    chain: &'a [Arc<Strategy>],
    /// The flow was only observed: its host is not targeted.
    observing: bool,
    evidence: Evidence,
    /// The level the flow was sent at.
    flow_level: Option<usize>,
    /// The level the failure moves the host on from (see [`failed_level`]).
    current: usize,
    entry: Option<LearnedEntry>,
    decay: DecayState,
    /// The host's failures in the current `auto.window`, this one included.
    tally: FailWindow,
    /// `auto.fail-threshold`.
    threshold: u32,
    /// The host has stayed long enough on its level to move on.
    dwelt: bool,
    now: Instant,
}

impl Failure<'_> {
    fn chain_len(&self) -> usize {
        self.chain.len().max(1)
    }
}

impl Policy {
    /// Counts a failure for the flow's host and escalates or auto-lists it
    /// once `auto.fail-threshold` failures happened within `auto.window`
    /// (auto-listing also needs one failure that is not a redirect).
    ///
    /// Escalating needs fresh evidence: only flows started at the host's
    /// current level after it got there (or was auto-listed) count, and the
    /// host must have stayed `auto.dwell` seconds on the level (doubled per
    /// restart) before a failure moves it on. When the last level fails
    /// like that, the host starts over at level 0.
    ///
    /// Hosts on probation skip the threshold: a host that fails right below
    /// the level it was de-escalated from goes straight back to it, and an
    /// expired auto-listed host is listed again on its first failure (see
    /// [`decay`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_failure(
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
        if !learns_from(profile, learning, state, host, evidence, now) {
            return outcomes;
        }
        let auto = &profile.profile.auto;
        let chain = profile.chain_for(state.rule, host);
        let entry = learning.store.get(host).cloned();
        let decay = learning.store.decay(host).cloned().unwrap_or_default();
        let current = failed_level(entry.as_ref(), state.level, chain.len().max(1));
        let strong = evidence == Evidence::Strong;
        let tally = learning.count_failure(host, strong, now, Duration::from_secs(auto.window));
        let dwelt = learning.dwelt(host, now, Duration::from_secs(decay.dwell(auto.dwell)));
        let failure = Failure {
            host,
            rule: state.rule,
            chain,
            observing: state.observing(),
            evidence,
            flow_level: state.level,
            current,
            entry,
            decay,
            tally,
            threshold: auto.fail_threshold,
            dwelt,
            now,
        };
        if let Some(kind) = self.apply(learning, transition(&failure), failure) {
            outcomes.push(Self::outcome(state, host.to_string(), kind));
        }
        outcomes
    }

    /// Carries out `transition` for `failure`: updates the host's learned
    /// entry, its failure window and level epoch, and the counters. Returns
    /// what to report besides the failure itself.
    fn apply(&self, learning: &mut Learning, transition: Transition, failure: Failure<'_>) -> Option<OutcomeKind> {
        let Failure { host, rule, chain, current: from, entry, mut decay, tally, now, .. } = failure;
        let unix = self.unix_now();
        let pin = |level: usize| chain.get(level).map(|s| LearnedStrategy::new(rule, s));
        if transition != Transition::Count {
            // An outage that shows soon after undoes it (see `learns_from`).
            learning.remember(host, now);
        }
        match transition {
            Transition::Count => None,
            Transition::Reinstate { to } => {
                let mut entry = entry?;
                learning.windows.remove(host);
                learning.level_changed(host, now, true);
                entry.level = to;
                entry.strategy = pin(to);
                entry.failures = 0;
                entry.last_failure = Some(unix);
                entry.updated = unix;
                decay.clear_proven();
                decay.probe_failed(unix);
                learning.store.upsert_with(entry, decay);
                self.escalations.fetch_add(1, Ordering::Relaxed);
                Some(OutcomeKind::Escalated { from, to })
            }
            Transition::Relist => {
                let mut entry = entry?;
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
                Some(OutcomeKind::AutoListed)
            }
            Transition::AutoList => {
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
                        strategy: entry.and_then(|e| e.strategy),
                    },
                    decay,
                );
                Some(OutcomeKind::AutoListed)
            }
            Transition::Record | Transition::Escalate { .. } | Transition::Restart => {
                let mut entry = entry.unwrap_or_else(|| LearnedEntry {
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
                entry.failures = tally.count;
                entry.last_failure = Some(unix);
                entry.updated = unix;
                decay.streak = 0;
                let to = match transition {
                    Transition::Escalate { to } => to,
                    Transition::Restart => 0,
                    _ => {
                        learning.store.upsert_with(entry, decay);
                        return None;
                    }
                };
                learning.windows.remove(host);
                learning.level_changed(host, now, true);
                entry.level = to;
                entry.strategy = pin(to);
                entry.failures = 0;
                decay.clear_proven();
                decay.restart(unix);
                self.escalations.fetch_add(1, Ordering::Relaxed);
                if transition == Transition::Restart {
                    // Each restart doubles the dwell: a host nothing works
                    // for is retried ever more slowly, never left on a
                    // level that keeps failing.
                    decay.restarts = decay.restarts.saturating_add(1).min(decay::MAX_BACKOFF);
                    self.restarts.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(host, from, "every level of the chain failed: starting over at level 0");
                }
                learning.store.upsert_with(entry, decay);
                Some(OutcomeKind::Escalated { from, to })
            }
        }
    }
}

/// Whether a failure of `state`'s flow to `host` may change what is
/// learned about the host. A failure that is not a calibration counts
/// towards a broad outage first, which holds learning (see [`outage`]).
fn learns_from(
    profile: &CompiledProfile,
    learning: &mut Learning,
    state: &FlowState,
    host: &str,
    evidence: Evidence,
    now: Instant,
) -> bool {
    if evidence != Evidence::Calibration {
        match learning.outage.failure(rules::host_of(host), now) {
            outage::Verdict::Learn => {}
            outage::Verdict::Held => return false,
            outage::Verdict::Started => {
                // Failures counted before it showed were the outage's, and
                // so is what they changed: with `fail-threshold` 2, the
                // first sites escalated or were listed before the outage
                // could show.
                learning.windows.clear();
                let undone = learning.undo_recent(now);
                if undone > 0 {
                    tracing::warn!(
                        undone,
                        "outage: undid what failures in the {} s before it showed taught auto mode about {undone} \
                         host(s)",
                        outage::WINDOW.as_secs()
                    );
                }
                return false;
            }
        }
    }
    let p = &profile.profile;
    let enabled = if state.observing() { p.targets.auto_hostlist } else { p.auto.enabled };
    if !enabled {
        return false;
    }
    if evidence == Evidence::Calibration {
        // The flow is resolved and its server's estimate lowered (see
        // `on_signal`); the strategy keeps its level.
        return false;
    }
    // When the host's level changed since this flow started (another flow
    // escalated it, decay lowered it, the chain changed), the flow tested
    // another level. That includes a flow moved up by a retransmission:
    // the DPI may already have flagged it at the level it started at, so
    // its failure says nothing about the new one. Likewise a flow that
    // started while the host was only observed and failed after it was
    // auto-listed (desynced from a retransmission on, or not at all): it
    // says nothing about level 0.
    state.epoch == learning.epoch_of(host)
}

/// The level a failure moves its host on from: the learned one, or the
/// higher level the flow was sent at when a server not known to be Unix
/// skipped the learned one (see [`server_os`](crate::server_os)): the flow
/// failed there.
fn failed_level(entry: Option<&LearnedEntry>, flow_level: Option<usize>, chain_len: usize) -> usize {
    let learned = entry.map_or(0, |e| e.level).min(chain_len - 1);
    flow_level.filter(|&l| l > learned && l < chain_len).unwrap_or(learned)
}

/// Decides what `failure` does to its host. The probations come first and
/// skip the threshold; otherwise an observed host is auto-listed, and a
/// targeted one moves on once it reached the threshold and the dwell.
fn transition(failure: &Failure<'_>) -> Transition {
    let f = failure;
    let last = f.chain_len() - 1;
    if !f.observing
        && f.flow_level == Some(f.current)
        && f.entry.is_some()
        && let Some(to) = f.decay.proven.map(|proven| proven.min(last))
        && to > f.current
    {
        return Transition::Reinstate { to };
    }
    // Redirects never list.
    if f.observing
        && f.evidence == Evidence::Strong
        && f.decay.was_listed
        && f.entry.as_ref().is_some_and(|e| !e.auto_listed)
    {
        return Transition::Relist;
    }
    let reached = f.tally.count >= f.threshold.max(1);
    if f.observing {
        let listed = f.entry.as_ref().is_some_and(|e| e.auto_listed);
        return if reached && f.tally.strong > 0 && !listed { Transition::AutoList } else { Transition::Count };
    }
    // Failures before the dwell is over count, but only one after it moves
    // the host on: a burst of connections that all failed within a moment
    // climbs one level, not the chain.
    let moves = reached && f.dwelt;
    if moves && f.current < last {
        Transition::Escalate { to: f.current + 1 }
    } else if moves && last > 0 {
        Transition::Restart
    } else if f.entry.is_some() {
        Transition::Record
    } else {
        Transition::Count
    }
}

//! Forgetting: how learned levels and auto-listed hosts decay.
//!
//! Without decay one bad evening (a flaky link, an outage, a censor's
//! experiment) pins a host to an aggressive strategy, or to the automatic
//! host list, forever. The rules, with the `[auto]` keys that tune them:
//!
//! * **De-escalation** (`decay-after`, `decay-successes`): once a host has
//!   gone `decay-after` seconds without a failure since its level last
//!   changed, and collected `decay-successes` successes meanwhile, its level
//!   drops by one. The level it came from is remembered as *proven*.
//! * **Going straight back**: a failure while below the proven level returns
//!   to it at once, without waiting for `fail-threshold` failures, so a
//!   host that still needs level N loses one connection, not a whole window
//!   of them. Every such failed probe doubles the next quiet period (up to
//!   [`MAX_BACKOFF`] doublings, 16 times), so a host that needs its level
//!   is re-tested ever more rarely instead of flapping. A probe that holds
//!   for a full quiet period clears the doubling.
//! * **Expiry** (`hostlist-expire`): an auto-listed host leaves the
//!   automatic list after that long without failures (doubled the same
//!   way). For another such period it stays on probation: one failure
//!   lists it again.
//! * **Pruning** (`forget-after`): entries whose host was neither reached
//!   nor failed for that long are deleted, as are entries left with nothing
//!   to remember (level 0, not listed, no probation, no restart: a host
//!   that started its chain over is remembered until a success, see
//!   [`DecayState::restarts`]).
//!
//! A value of 0 turns the corresponding rule off. Times are Unix seconds,
//! persisted with each entry so decay continues across restarts.

use crate::LearnedEntry;
use fastdpi_config::AutoConfig;
use serde::{Deserialize, Serialize};

/// Most doublings of a quiet period after failed probes (2^4 = 16 times).
pub const MAX_BACKOFF: u8 = 4;

/// The decay settings of a profile (`[auto]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecayRules {
    /// Quiet seconds before a level drops by one (0 = never).
    pub decay_after: u64,
    /// Successes needed during that quiet period.
    pub decay_successes: u32,
    /// Quiet seconds before an auto-listed host is unlisted (0 = never).
    pub hostlist_expire: u64,
    /// Unseen seconds before an entry is deleted (0 = never).
    pub forget_after: u64,
}

impl DecayRules {
    pub fn from_config(auto: &AutoConfig) -> Self {
        Self {
            decay_after: auto.decay_after,
            decay_successes: auto.decay_successes,
            hostlist_expire: auto.hostlist_expire,
            forget_after: auto.forget_after,
        }
    }
}

/// Decay bookkeeping kept with every learned entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DecayState {
    /// When the level or the listing last changed (Unix seconds). None for
    /// entries written before decay existed: their `updated` stands in.
    pub since: Option<u64>,
    /// Successes since the level changed or the last failure.
    pub streak: u32,
    /// The level the host was proven to need before its last de-escalation.
    /// While the host is below it, one failure returns there.
    pub proven: Option<usize>,
    /// The strategy at `proven` when it was proven, as fastdpi writes it:
    /// `proven` follows it when the chain is edited (see `rebase` in
    /// `learning`). None for entries whose level kept no strategy, and in
    /// files written before it was kept.
    pub proven_strategy: Option<String>,
    /// The host was auto-listed until it expired; one failure re-lists it.
    pub was_listed: bool,
    /// Failed probes in a row; each doubles the next quiet period.
    pub backoff: u8,
    /// Times in a row the last level of the chain failed and the host
    /// started over at level 0; each doubles `auto.dwell`. Cleared by a
    /// success. An entry with restarts is kept, even at level 0.
    pub restarts: u8,
}

impl DecayState {
    /// A fresh state for an entry whose level or listing changed at `now`.
    pub fn changed_at(now: u64) -> Self {
        Self { since: Some(now), ..Self::default() }
    }

    /// Records a level or listing change at `now`.
    pub(crate) fn restart(&mut self, now: u64) {
        self.since = Some(now);
        self.streak = 0;
    }

    /// Forgets the proven level.
    pub(crate) fn clear_proven(&mut self) {
        self.proven = None;
        self.proven_strategy = None;
    }

    /// Records a failed probe: the next quiet period doubles.
    pub(crate) fn probe_failed(&mut self, now: u64) {
        self.backoff = self.backoff.saturating_add(1).min(MAX_BACKOFF);
        self.restart(now);
    }

    fn factor(&self) -> u64 {
        1 << self.backoff.min(MAX_BACKOFF)
    }

    /// `dwell` doubled once per restart, up to [`MAX_BACKOFF`] times.
    pub(crate) fn dwell(&self, dwell: u64) -> u64 {
        dwell.saturating_mul(1 << self.restarts.min(MAX_BACKOFF))
    }
}

/// What maintenance changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum DecayEvent {
    /// The level dropped by one after a quiet period.
    Deescalated { host: String, from: usize, to: usize },
    /// An auto-listed host left the automatic list after `hostlist-expire`.
    Unlisted { host: String },
    /// The entry was deleted: unseen for `forget-after` (`stale`), or
    /// decayed to the point where there is nothing left to remember.
    Forgotten { host: String, stale: bool },
}

impl DecayEvent {
    pub fn host(&self) -> &str {
        match self {
            DecayEvent::Deescalated { host, .. }
            | DecayEvent::Unlisted { host }
            | DecayEvent::Forgotten { host, .. } => host,
        }
    }
}

/// Applies the rules to one entry at `now`. Returns false when the entry
/// should be deleted. Pushes what changed to `events`. With `hold_level`
/// the level stays where it is and the entry is only forgotten when stale:
/// its level indexes a chain the profile does not have.
pub(crate) fn maintain(
    entry: &mut LearnedEntry,
    state: &mut DecayState,
    now: u64,
    rules: &DecayRules,
    hold_level: bool,
    events: &mut Vec<DecayEvent>,
) -> bool {
    let host = &entry.host;
    let seen = entry.last_success.max(entry.last_failure).unwrap_or(entry.updated);
    if rules.forget_after > 0 && now.saturating_sub(seen) >= rules.forget_after {
        events.push(DecayEvent::Forgotten { host: host.clone(), stale: true });
        return false;
    }
    let since = state.since.unwrap_or(entry.updated);
    // Since the level or listing changed, or the last failure if later.
    let quiet = now.saturating_sub(since.max(entry.last_failure.unwrap_or(0)));
    // Since the last failure (listing a host always records one).
    let without_failure = now.saturating_sub(entry.last_failure.unwrap_or(since));

    if entry.auto_listed
        && rules.hostlist_expire > 0
        && without_failure >= rules.hostlist_expire.saturating_mul(state.factor())
    {
        entry.auto_listed = false;
        entry.updated = now;
        state.was_listed = true;
        state.restart(now);
        events.push(DecayEvent::Unlisted { host: host.clone() });
        return true;
    }
    if state.was_listed && !entry.auto_listed && (rules.hostlist_expire == 0 || quiet >= rules.hostlist_expire) {
        // Probation over without a failure: the host is not blocked.
        state.was_listed = false;
        state.backoff = 0;
        entry.updated = now;
    }

    let successes = rules.decay_successes.max(1);
    if hold_level {
        return true;
    }
    if rules.decay_after > 0
        && (entry.level > 0 || state.proven.is_some())
        && state.streak >= successes
        && quiet >= rules.decay_after.saturating_mul(state.factor())
    {
        if state.proven.is_some() {
            // The previous step down held for a full period.
            state.backoff = 0;
        }
        if entry.level > 0 {
            state.proven = Some(entry.level);
            state.proven_strategy = entry.strategy.as_ref().map(|s| s.text.clone());
            entry.level -= 1;
            events.push(DecayEvent::Deescalated { host: host.clone(), from: entry.level + 1, to: entry.level });
        } else {
            state.clear_proven();
        }
        entry.failures = 0;
        entry.updated = now;
        state.restart(now);
    }

    let empty =
        entry.level == 0 && !entry.auto_listed && !state.was_listed && state.proven.is_none() && state.restarts == 0;
    if empty {
        events.push(DecayEvent::Forgotten { host: host.clone(), stale: false });
    }
    !empty
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const T0: u64 = 1_800_000_000;

    fn rules() -> DecayRules {
        DecayRules { decay_after: DAY, decay_successes: 3, hostlist_expire: 30 * DAY, forget_after: 90 * DAY }
    }

    fn entry(level: usize, auto_listed: bool) -> LearnedEntry {
        LearnedEntry {
            host: "example.com".into(),
            level,
            auto_listed,
            successes: 0,
            failures: 0,
            last_success: Some(T0),
            last_failure: Some(T0),
            updated: T0,
            strategy: None,
        }
    }

    /// Runs maintenance at `now` and returns (kept, events).
    fn run(e: &mut LearnedEntry, s: &mut DecayState, now: u64) -> (bool, Vec<DecayEvent>) {
        let mut events = Vec::new();
        let kept = maintain(e, s, now, &rules(), false, &mut events);
        (kept, events)
    }

    /// Successes at `at`.
    fn succeed(e: &mut LearnedEntry, s: &mut DecayState, at: u64, n: u32) {
        e.last_success = Some(at);
        e.successes += n;
        s.streak += n;
    }

    #[test]
    fn levels_drop_one_step_per_quiet_period_with_successes() {
        let mut e = entry(2, false);
        let mut s = DecayState::changed_at(T0);
        // Quiet but no successes: nothing happens.
        assert_eq!(run(&mut e, &mut s, T0 + 2 * DAY), (true, vec![]));
        succeed(&mut e, &mut s, T0 + 2 * DAY, 2);
        assert_eq!(run(&mut e, &mut s, T0 + 2 * DAY), (true, vec![]), "two successes are not enough");
        succeed(&mut e, &mut s, T0 + 2 * DAY, 1);
        let (kept, events) = run(&mut e, &mut s, T0 + 2 * DAY);
        assert!(kept);
        assert_eq!(events, [DecayEvent::Deescalated { host: "example.com".into(), from: 2, to: 1 }]);
        assert_eq!((e.level, s.proven, s.streak, s.since), (1, Some(2), 0, Some(T0 + 2 * DAY)));

        // One period at a time: not again right away.
        succeed(&mut e, &mut s, T0 + 2 * DAY + 10, 5);
        assert_eq!(run(&mut e, &mut s, T0 + 2 * DAY + 3600), (true, vec![]));
        let (_, events) = run(&mut e, &mut s, T0 + 3 * DAY);
        assert_eq!(events, [DecayEvent::Deescalated { host: "example.com".into(), from: 1, to: 0 }]);
        assert_eq!(s.proven, Some(1));

        // Level 0 holding for a period ends probation: nothing left to keep.
        succeed(&mut e, &mut s, T0 + 4 * DAY, 3);
        let (kept, events) = run(&mut e, &mut s, T0 + 4 * DAY);
        assert!(!kept);
        assert_eq!(events, [DecayEvent::Forgotten { host: "example.com".into(), stale: false }]);
    }

    #[test]
    fn a_failure_restarts_the_quiet_period() {
        let mut e = entry(1, false);
        let mut s = DecayState::changed_at(T0);
        succeed(&mut e, &mut s, T0 + DAY / 2, 5);
        e.last_failure = Some(T0 + DAY / 2);
        s.streak = 0;
        succeed(&mut e, &mut s, T0 + DAY, 5);
        assert_eq!(run(&mut e, &mut s, T0 + DAY + 1), (true, vec![]));
        let (_, events) = run(&mut e, &mut s, T0 + DAY / 2 + DAY);
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn failed_probes_back_off_and_a_held_probe_resets() {
        let mut e = entry(1, false);
        let mut s = DecayState { backoff: 2, proven: Some(2), ..DecayState::changed_at(T0) };
        succeed(&mut e, &mut s, T0 + DAY, 10);
        // Backoff 2: four days instead of one.
        assert_eq!(run(&mut e, &mut s, T0 + 3 * DAY), (true, vec![]));
        let (_, events) = run(&mut e, &mut s, T0 + 4 * DAY);
        assert_eq!(events, [DecayEvent::Deescalated { host: "example.com".into(), from: 1, to: 0 }]);
        assert_eq!(s.backoff, 0, "level 1 held for a full period");

        let mut s = DecayState::default();
        for _ in 0..10 {
            s.probe_failed(T0);
        }
        assert_eq!((s.backoff, s.factor()), (MAX_BACKOFF, 16));
    }

    #[test]
    fn auto_listed_hosts_expire_then_leave_probation() {
        let mut e = entry(0, true);
        let mut s = DecayState::changed_at(T0);
        succeed(&mut e, &mut s, T0 + 10 * DAY, 50);
        assert_eq!(run(&mut e, &mut s, T0 + 29 * DAY), (true, vec![]));
        let (kept, events) = run(&mut e, &mut s, T0 + 30 * DAY);
        assert!(kept);
        assert_eq!(events, [DecayEvent::Unlisted { host: "example.com".into() }]);
        assert!(!e.auto_listed && s.was_listed);

        // Another quiet period: probation over, nothing left to keep.
        e.last_success = Some(T0 + 59 * DAY);
        assert_eq!(run(&mut e, &mut s, T0 + 59 * DAY), (true, vec![]));
        let (kept, events) = run(&mut e, &mut s, T0 + 60 * DAY);
        assert!(!kept);
        assert_eq!(events, [DecayEvent::Forgotten { host: "example.com".into(), stale: false }]);
    }

    #[test]
    fn expiry_backs_off_after_relisting() {
        let mut e = entry(0, true);
        let mut s = DecayState { backoff: 1, ..DecayState::changed_at(T0) };
        e.last_success = Some(T0 + 50 * DAY);
        assert_eq!(run(&mut e, &mut s, T0 + 59 * DAY), (true, vec![]));
        assert_eq!(run(&mut e, &mut s, T0 + 60 * DAY).1, [DecayEvent::Unlisted { host: "example.com".into() }]);
    }

    #[test]
    fn unseen_entries_are_forgotten() {
        let mut e = entry(3, true);
        let mut s = DecayState::changed_at(T0);
        assert!(run(&mut e, &mut s, T0 + 89 * DAY).0, "unlisted, but still remembered");
        let (kept, events) = run(&mut e, &mut s, T0 + 90 * DAY);
        assert!(!kept);
        assert_eq!(events, [DecayEvent::Forgotten { host: "example.com".into(), stale: true }]);
    }

    #[test]
    fn old_entries_without_decay_state_use_updated() {
        let mut e = entry(1, false);
        e.last_failure = None;
        let mut s = DecayState { streak: 3, ..DecayState::default() };
        assert_eq!(run(&mut e, &mut s, T0 + DAY - 1), (true, vec![]));
        assert_eq!(run(&mut e, &mut s, T0 + DAY).1.len(), 1);
    }

    #[test]
    fn a_restarted_entry_is_kept_at_level_0_until_a_success() {
        let mut e = entry(0, false);
        let mut s = DecayState { restarts: 1, ..DecayState::changed_at(T0) };
        assert_eq!(run(&mut e, &mut s, T0 + DAY), (true, vec![]), "it remembers the restart");
        assert_eq!(s.dwell(5), 10);
        s.restarts = 0;
        assert!(!run(&mut e, &mut s, T0 + DAY).0, "nothing left to remember");
        let s = DecayState { restarts: 9, ..DecayState::default() };
        assert_eq!(s.dwell(5), 80, "doubled at most 16 times");
    }

    #[test]
    fn zero_turns_rules_off() {
        let off = DecayRules { decay_after: 0, decay_successes: 3, hostlist_expire: 0, forget_after: 0 };
        let mut e = entry(2, true);
        let mut s = DecayState { streak: 100, ..DecayState::changed_at(T0) };
        let mut events = Vec::new();
        assert!(maintain(&mut e, &mut s, T0 + 10_000 * DAY, &off, false, &mut events));
        assert!(events.is_empty());
        assert_eq!((e.level, e.auto_listed), (2, true));
    }
}

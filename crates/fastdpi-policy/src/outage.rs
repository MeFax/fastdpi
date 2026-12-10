//! Broad outages: when everything fails, it is not censorship.
//!
//! A captive portal (a hotel's, resetting TLS and redirecting HTTP to an
//! address) or an uplink that went down makes every site the browser
//! contacts fail at once. With `targets.all` (the `universal` profile)
//! each of them would climb its chain or, with `targets.auto-hostlist`, be
//! listed: learning from that poisons every host it touches.
//!
//! The rule, kept simple and deterministic: when within [`WINDOW`] at least
//! [`MIN_SITES`] sites (registrable domains, see [`crate::psl`]) failed and
//! did not succeed, and at most one site succeeded for every [`RATIO`]
//! failing ones, learning holds: failures are still reported, but they
//! neither count nor escalate nor list a host, and the failures counted
//! just before are dropped, as is what they changed within [`WINDOW`]
//! (`Learning::undo_recent`). The hold ends once [`RECOVERY_SITES`] sites
//! succeeded since it began, or [`COOLDOWN`] after the last failure that
//! still met the rule. Censorship looks different: a few blocked sites fail
//! while the rest of the page loads.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How far back failures and successes are compared.
pub(crate) const WINDOW: Duration = Duration::from_secs(20);
/// Sites that must fail within [`WINDOW`] for an outage.
pub(crate) const MIN_SITES: usize = 8;
/// Failing sites per succeeding one, at least, for an outage.
pub(crate) const RATIO: usize = 4;
/// Sites that must succeed during a hold to end it.
pub(crate) const RECOVERY_SITES: usize = 3;
/// A hold ends this long after the last failure that met the rule.
pub(crate) const COOLDOWN: Duration = Duration::from_secs(60);
/// Sites remembered per kind, at most (far more than the rule needs).
const MAX_SITES: usize = 1024;

/// What a failure means for learning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Learn from it.
    Learn,
    /// An outage is going on: do not.
    Held,
    /// This failure showed an outage: do not, and drop what was counted.
    Started,
}

/// Recent failures and successes by site, and the hold.
#[derive(Debug, Default)]
pub(crate) struct OutageGuard {
    /// Site → its last failure.
    failed: HashMap<String, Instant>,
    /// Site → its last success.
    succeeded: HashMap<String, Instant>,
    hold: Option<Hold>,
    /// Outages seen.
    pub(crate) outages: u64,
}

#[derive(Debug)]
struct Hold {
    until: Instant,
    /// Sites that succeeded since it began.
    recovered: HashSet<String>,
}

/// The site of a host name (its registrable domain, or the name itself).
fn site(host: &str) -> String {
    crate::psl::registrable_domain(host).unwrap_or(host).to_string()
}

fn note(map: &mut HashMap<String, Instant>, site: String, now: Instant) {
    if map.len() < MAX_SITES || map.contains_key(&site) {
        map.insert(site, now);
    }
}

impl OutageGuard {
    /// Whether learning holds.
    pub(crate) fn held(&self) -> bool {
        self.hold.is_some()
    }

    /// A failure of a connection to `host` (a plain name) at `now`.
    pub(crate) fn failure(&mut self, host: &str, now: Instant) -> Verdict {
        self.expire(now);
        self.prune(now);
        note(&mut self.failed, site(host), now);
        let failing = self.failed.keys().filter(|s| !self.succeeded.contains_key(*s)).count();
        let outage = failing >= MIN_SITES && self.succeeded.len() * RATIO <= failing;
        if let Some(hold) = &mut self.hold {
            if outage {
                hold.until = now + COOLDOWN;
            }
            return Verdict::Held;
        }
        if !outage {
            return Verdict::Learn;
        }
        self.hold = Some(Hold { until: now + COOLDOWN, recovered: HashSet::new() });
        self.outages += 1;
        let succeeding = self.succeeded.len();
        tracing::warn!(
            failing,
            succeeding,
            "{failing} sites failed within {} s and {succeeding} worked: a captive portal or a network outage, \
             not censorship; auto mode stops learning until sites work again",
            WINDOW.as_secs()
        );
        Verdict::Started
    }

    /// A success of a connection to `host` (a plain name) at `now`.
    pub(crate) fn success(&mut self, host: &str, now: Instant) {
        self.expire(now);
        self.prune(now);
        let site = site(host);
        if let Some(hold) = &mut self.hold {
            hold.recovered.insert(site.clone());
            if hold.recovered.len() >= RECOVERY_SITES {
                self.hold = None;
                tracing::info!("sites work again: auto mode learns again");
            }
        }
        note(&mut self.succeeded, site, now);
    }

    /// Ends a hold whose cooldown passed.
    pub(crate) fn expire(&mut self, now: Instant) {
        if self.hold.as_ref().is_some_and(|hold| now >= hold.until) {
            self.hold = None;
            tracing::info!("no outage-like failures for {} s: auto mode learns again", COOLDOWN.as_secs());
        }
    }

    fn prune(&mut self, now: Instant) {
        let recent = |at: &mut Instant| now.saturating_duration_since(*at) <= WINDOW;
        self.failed.retain(|_, at| recent(at));
        self.succeeded.retain(|_, at| recent(at));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn fail_sites(guard: &mut OutageGuard, sites: std::ops::Range<usize>, now: Instant) -> Vec<Verdict> {
        sites.map(|i| guard.failure(&format!("www.site{i}.example"), now)).collect()
    }

    #[test]
    fn eight_failing_sites_without_successes_hold() {
        let mut guard = OutageGuard::default();
        let t = Instant::now();
        assert!(fail_sites(&mut guard, 0..7, t).iter().all(|v| *v == Verdict::Learn));
        // Subdomains of a failing site are the same site.
        assert_eq!(guard.failure("cdn.site0.example", t), Verdict::Learn);
        assert_eq!(fail_sites(&mut guard, 7..8, t), [Verdict::Started]);
        assert_eq!(fail_sites(&mut guard, 8..9, t), [Verdict::Held]);
        assert!(guard.held() && guard.outages == 1);
    }

    #[test]
    fn failures_spread_beyond_the_window_do_not_add_up() {
        let mut guard = OutageGuard::default();
        let t = Instant::now();
        for i in 0..16 {
            assert_eq!(guard.failure(&format!("site{i}.example"), t + 3 * SECOND * i as u32), Verdict::Learn);
        }
        assert!(!guard.held());
    }

    #[test]
    fn enough_successes_rule_an_outage_out() {
        let mut guard = OutageGuard::default();
        let t = Instant::now();
        for i in 0..3 {
            guard.success(&format!("ok{i}.example"), t);
        }
        // 3 working sites: 12 failing ones would be needed.
        assert!(fail_sites(&mut guard, 0..11, t).iter().all(|v| *v == Verdict::Learn));
        assert_eq!(fail_sites(&mut guard, 11..12, t), [Verdict::Started]);
        // A site that failed and then worked does not count as failing.
        let mut guard = OutageGuard::default();
        fail_sites(&mut guard, 0..7, t);
        guard.success("site0.example", t);
        assert_eq!(fail_sites(&mut guard, 7..8, t), [Verdict::Learn]);
    }

    #[test]
    fn a_hold_ends_on_successes_or_after_the_cooldown() {
        let mut guard = OutageGuard::default();
        let t = Instant::now();
        fail_sites(&mut guard, 0..8, t);
        guard.success("a.example", t + SECOND);
        guard.success("www.a.example", t + SECOND);
        guard.success("b.example", t + SECOND);
        assert!(guard.held(), "two sites so far");
        guard.success("c.example", t + SECOND);
        assert!(!guard.held());

        let mut guard = OutageGuard::default();
        fail_sites(&mut guard, 0..8, t);
        // Failures that still meet the rule extend the hold.
        fail_sites(&mut guard, 0..8, t + 10 * SECOND);
        guard.expire(t + COOLDOWN);
        assert!(guard.held());
        guard.expire(t + 10 * SECOND + COOLDOWN);
        assert!(!guard.held());
    }

    #[test]
    fn memory_is_bounded() {
        let mut guard = OutageGuard::default();
        let t = Instant::now();
        for i in 0..(MAX_SITES + 100) {
            guard.success(&format!("ok{i}.example"), t);
        }
        assert_eq!(guard.succeeded.len(), MAX_SITES);
    }
}

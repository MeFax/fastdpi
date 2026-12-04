//! Strategy auto-tuner ("blockcheck").
//!
//! The tuner is engine-agnostic: the caller provides a [`BypassController`]
//! that makes the given strategy active for the *tuner's own* connections
//! (the CLI restricts the engine scope to its own PID, so the rest of the
//! system is unaffected while tuning).

use crate::util::{bounded_map, clamp_timeout, pick_addr};
use crate::{CheckOptions, ProbeOutcome, dns, normalize_domain, probe, verdict};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

/// Applies strategies for the duration of a tuning run.
pub trait BypassController {
    /// Activate `strategy` (DSL text) for TLS (or HTTP when tuning HTTP).
    fn apply(&mut self, strategy: &str) -> anyhow::Result<()>;
    /// Disable any bypass (baseline measurement).
    fn clear(&mut self) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TuneProtocol {
    Tls,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneOptions {
    /// Domains that must become reachable.
    pub domains: Vec<String>,
    /// Candidate strategies (DSL), tried in order.
    pub candidates: Vec<String>,
    pub protocol: TuneProtocol,
    /// Probes per domain per candidate (all must succeed).
    pub attempts: u32,
    pub timeout: Duration,
    /// Stop at the first candidate that passes every domain.
    pub stop_at_first: bool,
    /// Check options used for the baseline / address resolution.
    pub check: CheckOptions,
}

/// Progress callbacks.
///
/// Events are delivered on the thread that called [`tune`], in a
/// deterministic order: all `Resolving`, then one `Baseline` per resolvable
/// domain, then per candidate `Candidate`, its `Probe`s (grouped by domain,
/// in domain order) and `CandidateDone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuneProgress {
    Resolving {
        domain: String,
    },
    /// Outcome of the bypass-less measurement (the failing probe, or the last
    /// successful one).
    Baseline {
        domain: String,
        outcome: ProbeOutcome,
    },
    /// `index` is zero-based, `total` is the number of candidates.
    Candidate {
        index: usize,
        total: usize,
        strategy: String,
    },
    Probe {
        strategy: String,
        domain: String,
        outcome: ProbeOutcome,
    },
    CandidateDone {
        strategy: String,
        successes: u32,
        total: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateResult {
    pub strategy: String,
    pub successes: u32,
    pub total: u32,
    pub avg_latency_ms: Option<u64>,
}

impl CandidateResult {
    pub fn passed(&self) -> bool {
        self.total > 0 && self.successes == self.total
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneReport {
    /// Trusted address used per domain.
    pub targets: Vec<(String, Option<IpAddr>)>,
    /// Domains that were already reachable without bypass.
    pub already_ok: Vec<String>,
    pub results: Vec<CandidateResult>,
    /// Best candidate: passes everything, then lowest latency, then earliest.
    pub best: Option<String>,
    /// Up to 3 runners-up that also passed (for fallback chains).
    pub alternatives: Vec<String>,
}

/// Maximum number of runners-up reported in [`TuneReport::alternatives`].
const MAX_ALTERNATIVES: usize = 3;

/// Maximum number of domains probed concurrently.
const MAX_PARALLEL: usize = 8;

/// Network access of the tuner, abstracted so the selection logic can be
/// exercised with a fake in tests.
trait TuneBackend: Sync {
    /// Trusted address for `domain` (DoH, then alt DNS, then system).
    fn resolve(&self, domain: &str, check: &CheckOptions) -> Option<IpAddr>;
    /// One reachability probe.
    fn probe(
        &self,
        protocol: TuneProtocol,
        addr: IpAddr,
        domain: &str,
        timeout: Duration,
    ) -> ProbeOutcome;
}

/// The real network.
struct NetBackend;

impl TuneBackend for NetBackend {
    fn resolve(&self, domain: &str, check: &CheckOptions) -> Option<IpAddr> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Some(ip);
        }
        let timeout = clamp_timeout(check.timeout);
        let doh = dns::resolve_doh(domain, timeout);
        if let Some(ip) = pick_addr(doh.addrs(), check.prefer_ipv4) {
            return Some(ip);
        }
        if let Some(server) = check.alt_dns {
            let alt = catch_unwind(AssertUnwindSafe(|| {
                dns::resolve_udp(domain, server, timeout)
            }));
            if let Some(ip) = alt
                .ok()
                .and_then(|alt| pick_addr(alt.addrs(), check.prefer_ipv4))
            {
                return Some(ip);
            }
        }
        let system = dns::resolve_system(domain, timeout);
        let clean: Vec<IpAddr> = system
            .addrs()
            .iter()
            .copied()
            .filter(|ip| !verdict::is_sinkhole(*ip))
            .collect();
        pick_addr(&clean, check.prefer_ipv4)
    }

    fn probe(
        &self,
        protocol: TuneProtocol,
        addr: IpAddr,
        domain: &str,
        timeout: Duration,
    ) -> ProbeOutcome {
        match protocol {
            TuneProtocol::Tls => {
                probe::probe_tls(SocketAddr::new(addr, 443), domain, timeout).outcome
            }
            TuneProtocol::Http => {
                probe::probe_http(SocketAddr::new(addr, 80), domain, timeout).outcome
            }
        }
    }
}

/// Calls `clear()` when dropped (early return, panic in a callback...),
/// unless [`ClearGuard::finish`] already did.
struct ClearGuard<'a> {
    ctrl: &'a mut dyn BypassController,
    armed: bool,
}

impl ClearGuard<'_> {
    fn clear(&mut self) {
        if let Err(e) = self.ctrl.clear() {
            tracing::warn!("tuner: clearing the bypass failed: {e:#}");
        }
    }

    fn finish(mut self) {
        self.armed = false;
        self.clear();
    }
}

impl Drop for ClearGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.clear();
        }
    }
}

/// Probes every `(domain, addr)` up to `attempts` times (stopping a domain at
/// its first failure, since all attempts must succeed), domains in parallel.
fn probe_all(
    backend: &dyn TuneBackend,
    protocol: TuneProtocol,
    items: &[(String, IpAddr)],
    attempts: u32,
    timeout: Duration,
) -> Vec<Vec<ProbeOutcome>> {
    bounded_map(items, MAX_PARALLEL, |(domain, addr)| {
        let mut outcomes = Vec::with_capacity(attempts as usize);
        for _ in 0..attempts {
            let outcome = backend.probe(protocol, *addr, domain, timeout);
            let failed = !outcome.is_ok();
            outcomes.push(outcome);
            if failed {
                break;
            }
        }
        outcomes
    })
    .into_iter()
    .map(|r| {
        r.unwrap_or_else(|| vec![ProbeOutcome::Other("internal error: probe panicked".into())])
    })
    .collect()
}

/// Best = passes everything, lowest average latency, earliest index; then up
/// to [`MAX_ALTERNATIVES`] runners-up in the same order.
pub(crate) fn select_best(results: &[CandidateResult]) -> (Option<String>, Vec<String>) {
    let mut passed: Vec<(usize, &CandidateResult)> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.passed())
        .collect();
    passed.sort_by_key(|&(index, r)| (r.avg_latency_ms.unwrap_or(u64::MAX), index));
    let mut ranked = passed.into_iter().map(|(_, r)| r.strategy.clone());
    let best = ranked.next();
    (best, ranked.take(MAX_ALTERNATIVES).collect())
}

/// Runs the tuner. Resolves each domain once via DoH (fallback alt DNS,
/// then system), measures a baseline with `ctrl.clear()`, then for each
/// candidate calls `ctrl.apply()` and probes every still-blocked domain.
/// Always calls `ctrl.clear()` before returning. Errors from the controller
/// for one candidate mark that candidate as failed and continue.
///
/// Probes use `opts.timeout` and `opts.attempts` for both the baseline and
/// the candidates; a domain counts as already reachable only if every
/// baseline attempt succeeds. Domains that cannot be resolved are reported
/// in `targets` with `None` and are not probed.
pub fn tune(
    ctrl: &mut dyn BypassController,
    opts: &TuneOptions,
    progress: &mut dyn FnMut(TuneProgress),
) -> TuneReport {
    tune_with(ctrl, opts, progress, &NetBackend)
}

fn tune_with(
    ctrl: &mut dyn BypassController,
    opts: &TuneOptions,
    progress: &mut dyn FnMut(TuneProgress),
    backend: &dyn TuneBackend,
) -> TuneReport {
    let mut guard = ClearGuard { ctrl, armed: true };
    let attempts = opts.attempts.max(1);
    let timeout = clamp_timeout(opts.timeout);

    // 1. Resolve every domain once.
    let domains: Vec<String> = opts
        .domains
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect();
    for domain in &domains {
        progress(TuneProgress::Resolving {
            domain: domain.clone(),
        });
    }
    let addrs = bounded_map(&domains, MAX_PARALLEL, |domain| {
        backend.resolve(domain, &opts.check)
    });
    let targets: Vec<(String, Option<IpAddr>)> = domains
        .into_iter()
        .zip(addrs.into_iter().map(Option::flatten))
        .collect();
    let probeable: Vec<(String, IpAddr)> = targets
        .iter()
        .filter_map(|(domain, addr)| addr.map(|ip| (domain.clone(), ip)))
        .collect();

    // 2. Baseline without bypass.
    guard.clear();
    let baseline = probe_all(backend, opts.protocol, &probeable, attempts, timeout);
    let mut already_ok = Vec::new();
    let mut blocked: Vec<(String, IpAddr)> = Vec::new();
    for ((domain, addr), outcomes) in probeable.into_iter().zip(baseline) {
        let passed =
            outcomes.len() == attempts as usize && outcomes.iter().all(ProbeOutcome::is_ok);
        let outcome = outcomes
            .last()
            .cloned()
            .unwrap_or_else(|| ProbeOutcome::Other("not probed".into()));
        progress(TuneProgress::Baseline {
            domain: domain.clone(),
            outcome,
        });
        if passed {
            already_ok.push(domain);
        } else {
            blocked.push((domain, addr));
        }
    }

    // 3. Candidates, only if something is actually blocked.
    let mut results: Vec<CandidateResult> = Vec::new();
    if !blocked.is_empty() {
        let total_candidates = opts.candidates.len();
        let total = u32::try_from(blocked.len())
            .unwrap_or(u32::MAX)
            .saturating_mul(attempts);
        for (index, strategy) in opts.candidates.iter().enumerate() {
            progress(TuneProgress::Candidate {
                index,
                total: total_candidates,
                strategy: strategy.clone(),
            });
            let mut result = CandidateResult {
                strategy: strategy.clone(),
                successes: 0,
                total,
                avg_latency_ms: None,
            };
            match guard.ctrl.apply(strategy) {
                Err(e) => {
                    tracing::warn!("tuner: applying candidate {index} ({strategy}) failed: {e:#}");
                }
                Ok(()) => {
                    let per_domain = probe_all(backend, opts.protocol, &blocked, attempts, timeout);
                    let (mut latency_sum, mut latency_count) = (0u64, 0u64);
                    for ((domain, _), outcomes) in blocked.iter().zip(per_domain) {
                        for outcome in outcomes {
                            if let ProbeOutcome::Ok { latency_ms, .. } = &outcome {
                                result.successes = result.successes.saturating_add(1);
                                latency_sum = latency_sum.saturating_add(*latency_ms);
                                latency_count += 1;
                            }
                            progress(TuneProgress::Probe {
                                strategy: strategy.clone(),
                                domain: domain.clone(),
                                outcome,
                            });
                        }
                    }
                    result.avg_latency_ms = latency_sum.checked_div(latency_count);
                }
            }
            progress(TuneProgress::CandidateDone {
                strategy: strategy.clone(),
                successes: result.successes,
                total: result.total,
            });
            let passed = result.passed();
            results.push(result);
            if passed && opts.stop_at_first {
                break;
            }
        }
    }

    // 4. Ranking, then leave the system without bypass.
    let (best, alternatives) = select_best(&results);
    guard.finish();
    TuneReport {
        targets,
        already_ok,
        results,
        best,
        alternatives,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    type Active = Arc<Mutex<Option<String>>>;

    /// Records every call; `apply` fails for strategies in `fail_on`.
    struct FakeCtrl {
        active: Active,
        calls: Vec<String>,
        fail_on: Vec<String>,
        fail_clear: bool,
    }

    impl FakeCtrl {
        fn new(active: &Active) -> Self {
            Self {
                active: active.clone(),
                calls: Vec::new(),
                fail_on: Vec::new(),
                fail_clear: false,
            }
        }
    }

    impl BypassController for FakeCtrl {
        fn apply(&mut self, strategy: &str) -> anyhow::Result<()> {
            self.calls.push(format!("apply:{strategy}"));
            if self.fail_on.iter().any(|s| s == strategy) {
                anyhow::bail!("engine rejected {strategy}");
            }
            *self.active.lock().unwrap() = Some(strategy.to_owned());
            Ok(())
        }
        fn clear(&mut self) -> anyhow::Result<()> {
            self.calls.push("clear".into());
            *self.active.lock().unwrap() = None;
            if self.fail_clear {
                anyhow::bail!("clear failed")
            } else {
                Ok(())
            }
        }
    }

    /// Fake network: `addrs` per domain; `ok` maps (active strategy or
    /// "none", domain) to a latency, everything else is reset.
    struct FakeNet {
        active: Active,
        addrs: HashMap<String, IpAddr>,
        ok: HashMap<(String, String), u64>,
        probes: AtomicUsize,
        panic_on: Option<String>,
    }

    impl FakeNet {
        fn new(active: &Active, domains: &[&str]) -> Self {
            let addrs = domains
                .iter()
                .enumerate()
                .map(|(i, d)| {
                    (
                        d.to_string(),
                        IpAddr::from([10, 0, 0, u8::try_from(i + 1).unwrap()]),
                    )
                })
                .collect();
            Self {
                active: active.clone(),
                addrs,
                ok: HashMap::new(),
                probes: AtomicUsize::new(0),
                panic_on: None,
            }
        }
        fn works(mut self, strategy: &str, domain: &str, latency: u64) -> Self {
            self.ok.insert((strategy.into(), domain.into()), latency);
            self
        }
    }

    impl TuneBackend for FakeNet {
        fn resolve(&self, domain: &str, _check: &CheckOptions) -> Option<IpAddr> {
            self.addrs.get(domain).copied()
        }
        fn probe(
            &self,
            _protocol: TuneProtocol,
            addr: IpAddr,
            domain: &str,
            _timeout: Duration,
        ) -> ProbeOutcome {
            self.probes.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                self.addrs.get(domain),
                Some(&addr),
                "probed with the resolved address"
            );
            let active = self
                .active
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "none".into());
            if self.panic_on.as_deref() == Some(active.as_str()) {
                panic!("prober exploded");
            }
            match self.ok.get(&(active.clone(), domain.to_owned())) {
                Some(&latency_ms) => ProbeOutcome::Ok {
                    latency_ms,
                    detail: format!("TLSv1.3 via {active}"),
                },
                None => ProbeOutcome::Reset,
            }
        }
    }

    fn options(domains: &[&str], candidates: &[&str], stop_at_first: bool) -> TuneOptions {
        TuneOptions {
            domains: domains.iter().map(|d| d.to_string()).collect(),
            candidates: candidates.iter().map(|c| c.to_string()).collect(),
            protocol: TuneProtocol::Tls,
            attempts: 2,
            timeout: Duration::from_millis(100),
            stop_at_first,
            check: CheckOptions::default(),
        }
    }

    fn run(
        ctrl: &mut FakeCtrl,
        opts: &TuneOptions,
        net: &FakeNet,
    ) -> (TuneReport, Vec<TuneProgress>) {
        let mut events = Vec::new();
        let report = tune_with(ctrl, opts, &mut |e| events.push(e), net);
        (report, events)
    }

    #[test]
    fn best_is_lowest_latency_then_earliest() {
        let active = Active::default();
        let domains = ["a.com", "b.com"];
        let net = FakeNet::new(&active, &domains)
            // s1 only unblocks a.com
            .works("s1", "a.com", 10)
            // s2 passes, slow
            .works("s2", "a.com", 80)
            .works("s2", "b.com", 80)
            // s3 and s4 pass with the same latency: s3 wins (earlier)
            .works("s3", "a.com", 30)
            .works("s3", "b.com", 30)
            .works("s4", "a.com", 20)
            .works("s4", "b.com", 40);
        let mut ctrl = FakeCtrl::new(&active);
        let (report, _) = run(
            &mut ctrl,
            &options(&domains, &["s1", "s2", "s3", "s4"], false),
            &net,
        );

        assert_eq!(report.results.len(), 4);
        assert!(!report.results[0].passed());
        assert_eq!(report.results[0].successes, 2);
        assert_eq!(report.results[0].total, 4);
        assert_eq!(report.results[1].avg_latency_ms, Some(80));
        assert_eq!(report.results[2].avg_latency_ms, Some(30));
        assert_eq!(report.results[3].avg_latency_ms, Some(30));
        assert_eq!(report.best.as_deref(), Some("s3"));
        assert_eq!(
            report.alternatives,
            vec!["s4".to_string(), "s2".to_string()]
        );
        assert!(report.already_ok.is_empty());
        assert_eq!(ctrl.calls.last().map(String::as_str), Some("clear"));
        assert_eq!(
            ctrl.calls.first().map(String::as_str),
            Some("clear"),
            "baseline runs cleared"
        );
    }

    #[test]
    fn stop_at_first_stops() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com"])
            .works("s2", "a.com", 50)
            .works("s3", "a.com", 5);
        let mut ctrl = FakeCtrl::new(&active);
        let (report, _) = run(
            &mut ctrl,
            &options(&["a.com"], &["s1", "s2", "s3"], true),
            &net,
        );
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.best.as_deref(), Some("s2"));
        assert!(report.alternatives.is_empty());
        assert_eq!(ctrl.calls, vec!["clear", "apply:s1", "apply:s2", "clear"]);
    }

    #[test]
    fn controller_errors_mark_candidate_failed_and_continue() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com"])
            .works("bad", "a.com", 1)
            .works("good", "a.com", 9);
        let mut ctrl = FakeCtrl::new(&active);
        ctrl.fail_on.push("bad".into());
        let (report, events) = run(
            &mut ctrl,
            &options(&["a.com"], &["bad", "good"], false),
            &net,
        );
        assert_eq!(
            report.results[0],
            CandidateResult {
                strategy: "bad".into(),
                successes: 0,
                total: 2,
                avg_latency_ms: None
            }
        );
        assert!(report.results[1].passed());
        assert_eq!(report.best.as_deref(), Some("good"));
        assert!(events.contains(&TuneProgress::CandidateDone {
            strategy: "bad".into(),
            successes: 0,
            total: 2
        }));
        // No probe events for the candidate that could not be applied.
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, TuneProgress::Probe { strategy, .. } if strategy == "bad"))
        );
        assert_eq!(ctrl.calls.last().map(String::as_str), Some("clear"));
    }

    #[test]
    fn already_reachable_domains_skip_candidates() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com", "b.com"])
            .works("none", "a.com", 5)
            .works("none", "b.com", 7);
        let mut ctrl = FakeCtrl::new(&active);
        let (report, events) = run(
            &mut ctrl,
            &options(&["a.com", "b.com"], &["s1"], false),
            &net,
        );
        assert_eq!(
            report.already_ok,
            vec!["a.com".to_string(), "b.com".to_string()]
        );
        assert!(report.results.is_empty());
        assert_eq!(report.best, None);
        assert_eq!(ctrl.calls, vec!["clear", "clear"]);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, TuneProgress::Candidate { .. }))
        );
    }

    #[test]
    fn only_blocked_domains_are_probed_per_candidate() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["ok.com", "blocked.com"])
            .works("none", "ok.com", 5)
            .works("s1", "blocked.com", 12);
        let mut ctrl = FakeCtrl::new(&active);
        let (report, events) = run(
            &mut ctrl,
            &options(&["ok.com", "blocked.com"], &["s1"], false),
            &net,
        );
        assert_eq!(report.already_ok, vec!["ok.com".to_string()]);
        assert_eq!(report.results[0].total, 2);
        assert!(report.results[0].passed());
        let probed: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                TuneProgress::Probe { domain, .. } => Some(domain.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(probed, vec!["blocked.com", "blocked.com"]);
        // baseline: ok.com 2 + blocked.com 1 (stops at first failure); candidate: 2
        assert_eq!(net.probes.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn unresolvable_domains_are_reported_but_not_probed() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com"]).works("s1", "a.com", 3);
        let mut ctrl = FakeCtrl::new(&active);
        let (report, _) = run(
            &mut ctrl,
            &options(&["a.com", "gone.example"], &["s1"], false),
            &net,
        );
        assert_eq!(report.targets.len(), 2);
        assert_eq!(report.targets[1], ("gone.example".to_string(), None));
        assert_eq!(report.results[0].total, 2);
        assert_eq!(report.best.as_deref(), Some("s1"));
    }

    #[test]
    fn nothing_resolvable_means_no_candidates() {
        let active = Active::default();
        let net = FakeNet::new(&active, &[]);
        let mut ctrl = FakeCtrl::new(&active);
        let (report, _) = run(&mut ctrl, &options(&["x.com"], &["s1"], false), &net);
        assert!(report.results.is_empty());
        assert_eq!(report.best, None);
        assert_eq!(ctrl.calls, vec!["clear", "clear"]);
    }

    #[test]
    fn alternatives_capped_at_three() {
        let active = Active::default();
        let mut net = FakeNet::new(&active, &["a.com"]);
        let names = ["s0", "s1", "s2", "s3", "s4", "s5"];
        for (i, s) in names.iter().enumerate() {
            net = net.works(s, "a.com", 100 - i as u64);
        }
        let mut ctrl = FakeCtrl::new(&active);
        let (report, _) = run(&mut ctrl, &options(&["a.com"], &names, false), &net);
        assert_eq!(report.best.as_deref(), Some("s5"));
        assert_eq!(
            report.alternatives,
            vec!["s4".to_string(), "s3".to_string(), "s2".to_string()]
        );
    }

    #[test]
    fn progress_event_order() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com"]).works("s1", "a.com", 4);
        let mut ctrl = FakeCtrl::new(&active);
        let mut opts = options(&["A.com."], &["s1"], false);
        opts.attempts = 1;
        let (report, events) = run(&mut ctrl, &opts, &net);
        assert_eq!(
            report.targets,
            vec![("a.com".to_string(), Some(IpAddr::from([10, 0, 0, 1])))]
        );
        assert_eq!(
            events,
            vec![
                TuneProgress::Resolving {
                    domain: "a.com".into()
                },
                TuneProgress::Baseline {
                    domain: "a.com".into(),
                    outcome: ProbeOutcome::Reset
                },
                TuneProgress::Candidate {
                    index: 0,
                    total: 1,
                    strategy: "s1".into()
                },
                TuneProgress::Probe {
                    strategy: "s1".into(),
                    domain: "a.com".into(),
                    outcome: ProbeOutcome::Ok {
                        latency_ms: 4,
                        detail: "TLSv1.3 via s1".into()
                    },
                },
                TuneProgress::CandidateDone {
                    strategy: "s1".into(),
                    successes: 1,
                    total: 1
                },
            ]
        );
    }

    #[test]
    fn clear_errors_are_tolerated() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com"]).works("s1", "a.com", 4);
        let mut ctrl = FakeCtrl::new(&active);
        ctrl.fail_clear = true;
        let (report, _) = run(&mut ctrl, &options(&["a.com"], &["s1"], false), &net);
        assert_eq!(report.best.as_deref(), Some("s1"));
        assert_eq!(ctrl.calls.last().map(String::as_str), Some("clear"));
    }

    #[test]
    fn prober_panic_fails_the_candidate_only() {
        let active = Active::default();
        let mut net = FakeNet::new(&active, &["a.com"]).works("s2", "a.com", 4);
        net.panic_on = Some("s1".into());
        let mut ctrl = FakeCtrl::new(&active);
        let (report, _) = run(&mut ctrl, &options(&["a.com"], &["s1", "s2"], false), &net);
        assert!(!report.results[0].passed());
        assert_eq!(report.best.as_deref(), Some("s2"));
        assert_eq!(ctrl.calls.last().map(String::as_str), Some("clear"));
    }

    #[test]
    fn clear_is_called_even_if_progress_panics() {
        let active = Active::default();
        let net = FakeNet::new(&active, &["a.com"]);
        let mut ctrl = FakeCtrl::new(&active);
        let opts = options(&["a.com"], &["s1"], false);
        let result = catch_unwind(AssertUnwindSafe(|| {
            tune_with(
                &mut ctrl,
                &opts,
                &mut |e| {
                    if matches!(e, TuneProgress::Candidate { .. }) {
                        panic!("ui crashed");
                    }
                },
                &net,
            )
        }));
        assert!(result.is_err());
        assert_eq!(ctrl.calls.last().map(String::as_str), Some("clear"));
    }

    #[test]
    fn select_best_edge_cases() {
        assert_eq!(select_best(&[]), (None, vec![]));
        let r = |s: &str, ok: u32, total: u32, lat: Option<u64>| CandidateResult {
            strategy: s.into(),
            successes: ok,
            total,
            avg_latency_ms: lat,
        };
        // total == 0 never passes.
        assert_eq!(select_best(&[r("z", 0, 0, None)]), (None, vec![]));
        let (best, alts) = select_best(&[
            r("a", 1, 2, Some(1)),
            r("b", 2, 2, None),
            r("c", 2, 2, Some(500)),
        ]);
        assert_eq!(best.as_deref(), Some("c"));
        assert_eq!(alts, vec!["b".to_string()]);
    }
}

//! Strategy auto-tuner ("blockcheck").
//!
//! The tuner is engine-agnostic: the caller provides a [`BypassController`]
//! that makes the given strategy active for the *tuner's own* connections
//! (the CLI restricts the engine scope to its own PID, so the rest of the
//! system is unaffected while tuning).

use crate::{CheckOptions, ProbeOutcome, Resolution, dns, probe, verdict};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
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
    /// For TLS: bytes the server must send, counted from its ServerHello,
    /// before a probe counts as a success; 0: the ServerHello is enough.
    /// The profile's `[auto] success-bytes`, so that the tuner accepts what
    /// auto mode accepts (see [`probe::probe_tls_tuning`]).
    #[serde(default = "default_success_bytes")]
    pub success_bytes: u32,
}

/// `[auto] success-bytes` of the default profile.
pub const DEFAULT_SUCCESS_BYTES: u32 = 32 * 1024;

fn default_success_bytes() -> u32 {
    DEFAULT_SUCCESS_BYTES
}

/// Progress callbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuneProgress {
    Resolving { domain: String },
    Baseline { domain: String, outcome: ProbeOutcome },
    Candidate { index: usize, total: usize, strategy: String },
    Probe { strategy: String, domain: String, outcome: ProbeOutcome },
    CandidateDone { strategy: String, successes: u32, total: u32 },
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

/// Runs the tuner. Resolves each domain once via DoH (fallback alt DNS,
/// then system), measures a baseline with `ctrl.clear()`, then for each
/// candidate calls `ctrl.apply()` and probes every still-blocked domain.
/// Always calls `ctrl.clear()` before returning. Errors from the controller
/// for one candidate mark that candidate as failed and continue.
pub fn tune(ctrl: &mut dyn BypassController, opts: &TuneOptions, progress: &mut dyn FnMut(TuneProgress)) -> TuneReport {
    let check = opts.check.clone();
    let mut resolve = |domain: &str| resolve_trusted(domain, &check);
    let timeout = opts.timeout;
    let protocol = opts.protocol;
    let success_bytes = opts.success_bytes;
    let mut probe = |ip: IpAddr, domain: &str| match protocol {
        // The hello a browser sends, not rustls's small one: DPI behaviour
        // often depends on the size and segmentation of the hello. Its
        // ServerHello must answer it, not a fake, and the connection must
        // then carry data as auto mode requires.
        TuneProtocol::Tls => probe::probe_tls_tuning(SocketAddr::new(ip, 443), domain, timeout, success_bytes).outcome,
        TuneProtocol::Http => probe::probe_http(SocketAddr::new(ip, 80), domain, timeout).outcome,
    };
    tune_with(ctrl, opts, progress, &mut resolve, &mut probe)
}

/// DoH first, then the alternative resolver, then the system resolver;
/// bogon answers are never used.
fn resolve_trusted(domain: &str, check: &CheckOptions) -> Option<IpAddr> {
    let pick = |r: Resolution| -> Option<IpAddr> {
        let usable: Vec<IpAddr> = r.addrs().iter().copied().filter(|ip| !verdict::is_bogon(*ip)).collect();
        if check.prefer_ipv4 {
            usable.iter().find(|ip| ip.is_ipv4()).or(usable.first()).copied()
        } else {
            usable.first().copied()
        }
    };
    pick(dns::resolve_doh(domain, check.timeout))
        .or_else(|| check.alt_dns.and_then(|server| pick(dns::resolve_udp(domain, server, check.timeout))))
        .or_else(|| pick(dns::resolve_system(domain, check.timeout)))
}

/// [`tune`] with the network replaced by `resolve` and `probe`, so the
/// algorithm can be tested without one.
pub(crate) fn tune_with(
    ctrl: &mut dyn BypassController,
    opts: &TuneOptions,
    progress: &mut dyn FnMut(TuneProgress),
    resolve: &mut dyn FnMut(&str) -> Option<IpAddr>,
    probe: &mut dyn FnMut(IpAddr, &str) -> ProbeOutcome,
) -> TuneReport {
    let mut targets = Vec::new();
    for domain in &opts.domains {
        progress(TuneProgress::Resolving { domain: domain.clone() });
        targets.push((domain.clone(), resolve(domain)));
    }

    // Baseline: which domains need help at all.
    let _ = ctrl.clear();
    let mut already_ok = Vec::new();
    let mut blocked = Vec::new();
    for (domain, ip) in &targets {
        let Some(ip) = *ip else { continue };
        let outcome = probe(ip, domain);
        let ok = outcome.is_ok();
        progress(TuneProgress::Baseline { domain: domain.clone(), outcome });
        if ok {
            already_ok.push(domain.clone());
        } else {
            blocked.push((domain.clone(), ip));
        }
    }

    let attempts = opts.attempts.max(1);
    let total_per_candidate = u32::try_from(blocked.len()).unwrap_or(u32::MAX).saturating_mul(attempts);
    let mut results = Vec::new();
    if !blocked.is_empty() {
        let total = opts.candidates.len();
        for (index, strategy) in opts.candidates.iter().enumerate() {
            progress(TuneProgress::Candidate { index, total, strategy: strategy.clone() });
            let mut successes = 0;
            let mut latencies = Vec::new();
            if ctrl.apply(strategy).is_ok() {
                'domains: for (domain, ip) in &blocked {
                    for _ in 0..attempts {
                        let outcome = probe(*ip, domain);
                        if let ProbeOutcome::Ok { latency_ms, .. } = &outcome {
                            successes += 1;
                            latencies.push(*latency_ms);
                        }
                        let failed = !outcome.is_ok();
                        progress(TuneProgress::Probe { strategy: strategy.clone(), domain: domain.clone(), outcome });
                        // One failure already disqualifies the candidate.
                        if failed && opts.stop_at_first {
                            break 'domains;
                        }
                    }
                }
            }
            progress(TuneProgress::CandidateDone { strategy: strategy.clone(), successes, total: total_per_candidate });
            let avg_latency_ms =
                (!latencies.is_empty()).then(|| latencies.iter().sum::<u64>() / latencies.len() as u64);
            let result =
                CandidateResult { strategy: strategy.clone(), successes, total: total_per_candidate, avg_latency_ms };
            let passed = result.passed();
            results.push(result);
            if passed && opts.stop_at_first {
                break;
            }
        }
    }
    let _ = ctrl.clear();

    // Ranking: lowest latency first, earlier candidates win ties (they are
    // the less invasive ones).
    let mut passed: Vec<(usize, &CandidateResult)> = results.iter().enumerate().filter(|(_, r)| r.passed()).collect();
    passed.sort_by_key(|(i, r)| (r.avg_latency_ms.unwrap_or(u64::MAX), *i));
    let best = passed.first().map(|(_, r)| r.strategy.clone());
    let alternatives = passed.iter().skip(1).take(3).map(|(_, r)| r.strategy.clone()).collect();
    TuneReport { targets, already_ok, results, best, alternatives }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Recorder {
        active: Option<String>,
        log: Vec<String>,
        fail_apply: Vec<String>,
    }

    impl BypassController for Recorder {
        fn apply(&mut self, strategy: &str) -> anyhow::Result<()> {
            self.log.push(format!("apply {strategy}"));
            if self.fail_apply.iter().any(|s| s == strategy) {
                anyhow::bail!("engine refused {strategy}");
            }
            self.active = Some(strategy.to_string());
            Ok(())
        }
        fn clear(&mut self) -> anyhow::Result<()> {
            self.log.push("clear".into());
            self.active = None;
            Ok(())
        }
    }

    fn options(candidates: &[&str], stop_at_first: bool) -> TuneOptions {
        TuneOptions {
            domains: vec!["blocked.test".into(), "fine.test".into(), "nxdomain.test".into()],
            candidates: candidates.iter().map(|s| s.to_string()).collect(),
            protocol: TuneProtocol::Tls,
            attempts: 2,
            timeout: Duration::from_secs(1),
            stop_at_first,
            check: CheckOptions::default(),
            success_bytes: DEFAULT_SUCCESS_BYTES,
        }
    }

    /// Runs the tuner against a fake network in which `working` strategies
    /// (with their latency) unblock `blocked.test`.
    fn run(opts: &TuneOptions, ctrl: &mut Recorder, working: &[(&str, u64)]) -> (TuneReport, Vec<TuneProgress>) {
        let working: HashMap<String, u64> = working.iter().map(|(s, l)| (s.to_string(), *l)).collect();
        let active = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let mut events = Vec::new();
        let mut resolve = |d: &str| (d != "nxdomain.test").then(|| IpAddr::from([192, 0, 2, 1]));
        let report = {
            let active_for_probe = active.clone();
            let mut probe = |_: IpAddr, domain: &str| {
                let current = active_for_probe.borrow().clone();
                match (domain, current.as_deref().and_then(|s| working.get(s))) {
                    ("fine.test", _) => ProbeOutcome::Ok { latency_ms: 10, detail: "TLSv1.3".into() },
                    (_, Some(&latency_ms)) => ProbeOutcome::Ok { latency_ms, detail: "TLSv1.3".into() },
                    _ => ProbeOutcome::Reset,
                }
            };
            // Mirror the controller's state into the fake network.
            struct Mirror<'a> {
                inner: &'a mut Recorder,
                active: std::rc::Rc<std::cell::RefCell<Option<String>>>,
            }
            impl BypassController for Mirror<'_> {
                fn apply(&mut self, s: &str) -> anyhow::Result<()> {
                    self.inner.apply(s)?;
                    *self.active.borrow_mut() = self.inner.active.clone();
                    Ok(())
                }
                fn clear(&mut self) -> anyhow::Result<()> {
                    self.inner.clear()?;
                    *self.active.borrow_mut() = None;
                    Ok(())
                }
            }
            let mut mirror = Mirror { inner: ctrl, active: active.clone() };
            tune_with(&mut mirror, opts, &mut |e| events.push(e), &mut resolve, &mut probe)
        };
        (report, events)
    }

    #[test]
    fn finds_the_fastest_working_strategy() {
        let opts = options(&["split(1)", "disorder(1)", "fake disorder(2)", "fakedsplit(1)", "ipfrag(8)"], false);
        let mut ctrl = Recorder::default();
        let (report, events) =
            run(&opts, &mut ctrl, &[("disorder(1)", 80), ("fake disorder(2)", 30), ("ipfrag(8)", 30)]);
        assert_eq!(report.already_ok, ["fine.test"]);
        assert_eq!(report.targets[2], ("nxdomain.test".to_string(), None));
        assert_eq!(report.results.len(), 5);
        assert_eq!(report.best.as_deref(), Some("fake disorder(2)"), "fastest; earlier wins the tie");
        assert_eq!(report.alternatives, ["ipfrag(8)", "disorder(1)"]);
        let disorder = &report.results[1];
        assert_eq!((disorder.successes, disorder.total, disorder.avg_latency_ms), (2, 2, Some(80)));
        assert!(!report.results[0].passed());
        assert_eq!(ctrl.log.first().map(String::as_str), Some("clear"));
        assert_eq!(ctrl.log.last().map(String::as_str), Some("clear"), "always cleared at the end");
        assert!(matches!(events[0], TuneProgress::Resolving { .. }));
        assert!(events.iter().any(
            |e| matches!(e, TuneProgress::Baseline { domain, outcome: ProbeOutcome::Reset } if domain == "blocked.test")
        ));
    }

    #[test]
    fn stops_at_the_first_success() {
        let opts = options(&["split(1)", "disorder(1)", "fake disorder(2)"], true);
        let mut ctrl = Recorder::default();
        let (report, _) = run(&opts, &mut ctrl, &[("disorder(1)", 50), ("fake disorder(2)", 5)]);
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.best.as_deref(), Some("disorder(1)"));
        assert!(report.alternatives.is_empty());
        // The failing candidate stopped after its first failed probe.
        assert_eq!(report.results[0].successes, 0);
    }

    #[test]
    fn controller_errors_fail_only_that_candidate() {
        let opts = options(&["split(1)", "disorder(1)"], false);
        let mut ctrl = Recorder { fail_apply: vec!["disorder(1)".into()], ..Recorder::default() };
        let (report, _) = run(&opts, &mut ctrl, &[("split(1)", 20), ("disorder(1)", 10)]);
        assert_eq!(report.best.as_deref(), Some("split(1)"));
        assert!(!report.results[1].passed());
        assert_eq!(ctrl.log.last().map(String::as_str), Some("clear"));
    }

    #[test]
    fn nothing_to_do_when_everything_works() {
        let mut opts = options(&["split(1)"], false);
        opts.domains = vec!["fine.test".into()];
        let mut ctrl = Recorder::default();
        let (report, _) = run(&opts, &mut ctrl, &[]);
        assert!(report.results.is_empty());
        assert_eq!(report.best, None);
        assert_eq!(ctrl.log, ["clear", "clear"]);
    }
}

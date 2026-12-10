//! Strategy auto-tuner ("blockcheck").
//!
//! The tuner is engine-agnostic: the caller provides a [`BypassController`]
//! that makes the given strategy active for the *tuner's own* connections
//! (the CLI restricts the engine scope to its own PID, so the rest of the
//! system is unaffected while tuning).
//!
//! **Windows servers.** A fake that only a TCP MD5 option protects (see
//! [`fastdpi_desync::Strategy::md5_only_fakes`]) is taken as data by a
//! Windows server, so auto mode sends it only to servers whose SYN-ACK
//! says Unix (`fastdpi_policy::server_os`). The controller applies a
//! candidate the same way (see [`BypassController::apply`]): a probe of a
//! server not known to be Unix goes out untouched, as the connection
//! would at runtime. A candidate with such a fake is skipped when the
//! server of a domain still being tuned looks like Windows: it could not
//! unblock it. The controller reports what the engine's SYN-ACKs say
//! ([`BypassController::server_os`]; the tuner's own sockets cannot read a
//! TTL without raw access). The engine sees a server's SYN-ACK only once
//! it probed it with a candidate applied, so a winner with such a fake
//! whose servers are not all known comes with a warning.
//!
//! **Sites that work without it.** The winner may go into a chain every
//! site uses (the profile level of `universal`), yet the candidates are
//! only tried on the domains that need them. So a candidate that unblocks
//! them is also tried on control sites that worked without any bypass
//! (the given domains that already work, and [`CONTROL_HOSTS`] unless
//! replaced), and is refused when it breaks any of them: the next
//! candidate gets its chance. An MD5-only fake broke 11 of 49 such sites
//! in the field tests (docs/field-tests.md). A control site breaks a
//! candidate when most of its probes fail ([`CONTROL_PROBES`], or
//! `attempts` when more): one that fails now and then (a timeout of
//! `outlook.live.com`) must not refuse every candidate. A control site on
//! Windows never gets an MD5-only fake, here as at runtime, so it refuses
//! such a candidate no more than any other.

use crate::{CheckOptions, ProbeOutcome, Resolution, dns, probe, verdict};
use fastdpi_policy::ServerOs;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Control sites a winner is also tried on (see the module docs): stable,
/// served from different networks, and two (Office and Outlook) that the
/// MD5-only fake broke in the field tests, as it breaks Windows servers
/// (auto mode, and so the tuner, keeps such fakes from them now; they
/// still catch a candidate whose fakes reach a server otherwise).
pub const CONTROL_HOSTS: [&str; 4] = ["www.wikipedia.org", "www.cloudflare.com", "www.office.com", "outlook.live.com"];

/// Probes of each control site per candidate, at least: a majority of
/// them failing breaks the candidate, so a single transient failure does
/// not (see the module docs).
pub const CONTROL_PROBES: u32 = 3;

/// Applies strategies for the duration of a tuning run.
pub trait BypassController {
    /// Activate `strategy` (DSL text) for TLS (or HTTP when tuning HTTP),
    /// as auto mode would use it: when it sends MD5-only fakes, only on
    /// servers known to be Unix, leaving any other connection untouched
    /// (the engine's `OverrideMode::Gated`).
    fn apply(&mut self, strategy: &str) -> anyhow::Result<()>;
    /// Disable any bypass (baseline measurement).
    fn clear(&mut self) -> anyhow::Result<()>;
    /// What the SYN-ACKs from `ip` the engine saw say about the server's
    /// system, if anything.
    fn server_os(&mut self, _ip: IpAddr) -> Option<ServerOs> {
        None
    }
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
    /// Control sites (see the module docs): with Some, a candidate that
    /// unblocks every domain must not break the given domains that already
    /// work, nor these hosts when they work without bypass. None: no
    /// control check.
    #[serde(default)]
    pub controls: Option<Vec<String>>,
}

/// `[auto] success-bytes` of the default profile.
pub const DEFAULT_SUCCESS_BYTES: u32 = 32 * 1024;

fn default_success_bytes() -> u32 {
    DEFAULT_SUCCESS_BYTES
}

/// Progress callbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuneProgress {
    Resolving {
        domain: String,
    },
    Baseline {
        domain: String,
        outcome: ProbeOutcome,
    },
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
        /// Control sites the candidate broke: it is refused.
        broke: Vec<String>,
    },
    /// A control site without bypass; only those that work count.
    ControlBaseline {
        domain: String,
        outcome: ProbeOutcome,
    },
    /// A candidate that unblocked every domain, tried on a control site.
    ControlProbe {
        strategy: String,
        domain: String,
        outcome: ProbeOutcome,
    },
    /// The candidate was not tried (see the module docs).
    Skipped {
        index: usize,
        total: usize,
        strategy: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateResult {
    pub strategy: String,
    pub successes: u32,
    pub total: u32,
    pub avg_latency_ms: Option<u64>,
    /// Control sites that work without bypass and failed most of their
    /// probes with this candidate: it is refused even when it unblocked
    /// every domain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broke: Vec<String>,
}

impl CandidateResult {
    /// Unblocked every domain and broke no control site.
    pub fn passed(&self) -> bool {
        self.unblocked() && self.broke.is_empty()
    }

    /// Every probe of the domains being tuned succeeded.
    pub fn unblocked(&self) -> bool {
        self.total > 0 && self.successes == self.total
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Candidates not tried: they send fakes only an MD5 option protects,
    /// and a server in `windows_servers` would take those as data.
    #[serde(default)]
    pub skipped: Vec<String>,
    /// Tuned domains whose server looks like Windows.
    #[serde(default)]
    pub windows_servers: Vec<String>,
    /// Control sites that worked without bypass, which the winner was
    /// tried on too (see the module docs).
    #[serde(default)]
    pub controls: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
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

    // Control sites: the given domains that already work, then the hosts
    // of `opts.controls` that work without bypass. Only needed when there
    // is something to tune.
    let mut controls: Vec<(String, IpAddr)> = Vec::new();
    if let Some(hosts) = opts.controls.as_ref().filter(|_| !blocked.is_empty()) {
        for (domain, ip) in &targets {
            if let Some(ip) = ip.filter(|_| already_ok.contains(domain)) {
                controls.push((domain.clone(), ip));
            }
        }
        for host in hosts {
            if opts.domains.contains(host) || controls.iter().any(|(d, _)| d == host) {
                continue;
            }
            progress(TuneProgress::Resolving { domain: host.clone() });
            let Some(ip) = resolve(host) else { continue };
            let outcome = probe(ip, host);
            let ok = outcome.is_ok();
            progress(TuneProgress::ControlBaseline { domain: host.clone(), outcome });
            if ok {
                controls.push((host.clone(), ip));
            }
        }
    }

    let attempts = opts.attempts.max(1);
    let total_per_candidate = u32::try_from(blocked.len()).unwrap_or(u32::MAX).saturating_mul(attempts);
    let mut results = Vec::new();
    let mut skipped = Vec::new();
    let mut windows_servers: Vec<String> = Vec::new();
    if !blocked.is_empty() {
        let total = opts.candidates.len();
        for (index, strategy) in opts.candidates.iter().enumerate() {
            if md5_only(strategy) {
                let windows: Vec<String> = blocked
                    .iter()
                    .filter(|(_, ip)| ctrl.server_os(*ip) == Some(ServerOs::Windows))
                    .map(|(domain, _)| domain.clone())
                    .collect();
                if !windows.is_empty() {
                    let reason = format!(
                        "the server of {} looks like Windows, which takes fakes only an MD5 option protects as data",
                        windows.join(", ")
                    );
                    progress(TuneProgress::Skipped { index, total, strategy: strategy.clone(), reason });
                    skipped.push(strategy.clone());
                    for domain in windows {
                        if !windows_servers.contains(&domain) {
                            windows_servers.push(domain);
                        }
                    }
                    continue;
                }
            }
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
            // It unblocks every domain: it must not break what works. A
            // majority of a site's probes decides, and the probing stops
            // once it has.
            let mut broke = Vec::new();
            if successes == total_per_candidate {
                let probes = attempts.max(CONTROL_PROBES);
                'controls: for (domain, ip) in &controls {
                    let (mut ok, mut failed) = (0, 0);
                    loop {
                        let outcome = probe(*ip, domain);
                        if outcome.is_ok() {
                            ok += 1;
                        } else {
                            failed += 1;
                        }
                        progress(TuneProgress::ControlProbe {
                            strategy: strategy.clone(),
                            domain: domain.clone(),
                            outcome,
                        });
                        if 2 * failed > probes {
                            broke.push(domain.clone());
                            if opts.stop_at_first {
                                break 'controls;
                            }
                            break;
                        }
                        if 2 * ok >= probes {
                            break;
                        }
                    }
                }
            }
            progress(TuneProgress::CandidateDone {
                strategy: strategy.clone(),
                successes,
                total: total_per_candidate,
                broke: broke.clone(),
            });
            let avg_latency_ms =
                (!latencies.is_empty()).then(|| latencies.iter().sum::<u64>() / latencies.len() as u64);
            let result = CandidateResult {
                strategy: strategy.clone(),
                successes,
                total: total_per_candidate,
                avg_latency_ms,
                broke,
            };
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
    let mut warnings = Vec::new();
    if let Some(best) = best.as_deref().filter(|s| md5_only(s)) {
        let unknown: Vec<&str> =
            blocked.iter().filter(|(_, ip)| ctrl.server_os(*ip).is_none()).map(|(d, _)| d.as_str()).collect();
        if !unknown.is_empty() {
            warnings.push(format!(
                "{best} sends fakes only an MD5 option protects, and the system of the server of {} is not known: \
                 a Windows server takes such fakes as data (auto mode keeps them from servers that look like Windows)",
                unknown.join(", ")
            ));
        }
    }
    let controls = controls.into_iter().map(|(domain, _)| domain).collect();
    TuneReport { targets, already_ok, results, best, alternatives, skipped, windows_servers, controls, warnings }
}

/// Whether the candidate `strategy` sends fakes only an MD5 option protects.
fn md5_only(strategy: &str) -> bool {
    strategy.parse::<fastdpi_desync::Strategy>().is_ok_and(|s| s.md5_only_fakes())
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
        /// What the engine's SYN-ACKs say about every server.
        os: Option<ServerOs>,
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
        fn server_os(&mut self, _: IpAddr) -> Option<ServerOs> {
            self.os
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
            controls: None,
        }
    }

    /// Runs the tuner against a fake network in which `working` strategies
    /// (with their latency) unblock `blocked.test`.
    fn run(opts: &TuneOptions, ctrl: &mut Recorder, working: &[(&str, u64)]) -> (TuneReport, Vec<TuneProgress>) {
        run_breaking(opts, ctrl, working, &[])
    }

    /// [`run`], in which the `breaking` strategies also break every site
    /// that works without bypass (`fine.test`, `control.test`), and
    /// `down.test` never works.
    fn run_breaking(
        opts: &TuneOptions,
        ctrl: &mut Recorder,
        working: &[(&str, u64)],
        breaking: &[&str],
    ) -> (TuneReport, Vec<TuneProgress>) {
        let working: HashMap<String, u64> = working.iter().map(|(s, l)| (s.to_string(), *l)).collect();
        let active = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let mut events = Vec::new();
        let mut resolve = |d: &str| (d != "nxdomain.test").then(|| IpAddr::from([192, 0, 2, 1]));
        let report = {
            let active_for_probe = active.clone();
            let mut probe = |_: IpAddr, domain: &str| {
                let current = active_for_probe.borrow().clone();
                let breaks = current.as_deref().is_some_and(|s| breaking.contains(&s));
                match (domain, current.as_deref().and_then(|s| working.get(s))) {
                    ("down.test", _) => ProbeOutcome::Timeout,
                    ("fine.test" | "control.test", _) if breaks => ProbeOutcome::Reset,
                    ("fine.test" | "control.test", _) => ProbeOutcome::Ok { latency_ms: 10, detail: "TLSv1.3".into() },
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
                fn server_os(&mut self, ip: IpAddr) -> Option<ServerOs> {
                    self.inner.server_os(ip)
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

    const MD5_ONLY: &str = "fake(fooling=md5sig) split(1)";

    /// A candidate that unblocks the domain but breaks sites that work
    /// without bypass is refused, also when it is the fastest; the next one
    /// wins.
    #[test]
    fn a_winner_must_not_break_sites_that_work_without_it() {
        let candidates = ["split(1)", MD5_ONLY, "fake disorder(1)"];
        let working = [(MD5_ONLY, 5), ("fake disorder(1)", 50)];
        for stop_at_first in [true, false] {
            let mut opts = options(&candidates, stop_at_first);
            opts.controls = Some(vec!["control.test".into(), "down.test".into(), "fine.test".into()]);
            let mut ctrl = Recorder::default();
            let (report, events) = run_breaking(&opts, &mut ctrl, &working, &[MD5_ONLY]);
            assert_eq!(report.best.as_deref(), Some("fake disorder(1)"), "stop_at_first {stop_at_first}");
            // The given domain that works comes first; a control host that
            // does not work without bypass is no control.
            assert_eq!(report.controls, ["fine.test", "control.test"]);
            let md5 = &report.results[1];
            assert!(md5.unblocked() && !md5.passed(), "{md5:?}");
            let broke: &[&str] = if stop_at_first { &["fine.test"] } else { &["fine.test", "control.test"] };
            assert_eq!(md5.broke, broke);
            assert!(report.alternatives.is_empty(), "{:?}", report.alternatives);
            assert!(report.results[2].passed() && report.results[2].broke.is_empty());
            assert!(events.iter().any(|e| matches!(
                e,
                TuneProgress::ControlBaseline { domain, outcome: ProbeOutcome::Timeout } if domain == "down.test"
            )));
            assert!(events.iter().any(|e| matches!(
                e,
                TuneProgress::CandidateDone { strategy, broke, .. } if strategy == MD5_ONLY && broke[0] == "fine.test"
            )));
            // A failing candidate is never tried on the controls.
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, TuneProgress::ControlProbe { strategy, .. } if strategy == "split(1)"))
            );
        }

        // Nothing else works: no winner.
        let mut opts = options(&candidates, true);
        opts.controls = Some(vec!["control.test".into()]);
        let (report, _) = run_breaking(&opts, &mut Recorder::default(), &[(MD5_ONLY, 5)], &[MD5_ONLY]);
        assert_eq!(report.best, None);

        // Without the control check, the fastest wins as before.
        let mut opts = options(&candidates, false);
        opts.controls = None;
        let (report, events) = run_breaking(&opts, &mut Recorder::default(), &working, &[MD5_ONLY]);
        assert_eq!(report.best.as_deref(), Some(MD5_ONLY));
        assert!(report.controls.is_empty());
        assert!(!events.iter().any(|e| matches!(e, TuneProgress::ControlProbe { .. })));
    }

    #[test]
    fn md5_only_candidates_are_skipped_for_a_windows_server() {
        // A Windows server takes an MD5-only fake as data: the candidate is
        // never applied, and a TTL-limited fake wins instead.
        let opts = options(&["split(1)", MD5_ONLY, "fake disorder(1)"], true);
        let mut ctrl = Recorder { os: Some(ServerOs::Windows), ..Recorder::default() };
        let (report, events) = run(&opts, &mut ctrl, &[(MD5_ONLY, 5), ("fake disorder(1)", 50)]);
        assert_eq!(report.best.as_deref(), Some("fake disorder(1)"));
        assert_eq!(report.skipped, [MD5_ONLY]);
        assert_eq!(report.windows_servers, ["blocked.test"]);
        assert!(report.results.iter().all(|r| r.strategy != MD5_ONLY));
        assert!(!ctrl.log.iter().any(|l| l.contains("md5sig")), "{:?}", ctrl.log);
        assert!(events.iter().any(|e| matches!(
            e,
            TuneProgress::Skipped { index: 1, strategy, reason, .. } if strategy == MD5_ONLY && reason.contains("blocked.test")
        )));
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    #[test]
    fn md5_only_candidates_are_tried_for_other_servers() {
        let opts = options(&["split(1)", MD5_ONLY, "fake disorder(1)"], true);
        let mut ctrl = Recorder { os: Some(ServerOs::Unix), ..Recorder::default() };
        let (report, _) = run(&opts, &mut ctrl, &[(MD5_ONLY, 5), ("fake disorder(1)", 50)]);
        assert_eq!(report.best.as_deref(), Some(MD5_ONLY));
        assert!(report.skipped.is_empty() && report.warnings.is_empty());

        // Nothing known about the server: tried, but the winner comes with
        // a warning.
        let mut ctrl = Recorder::default();
        let (report, _) = run(&opts, &mut ctrl, &[(MD5_ONLY, 5)]);
        assert_eq!(report.best.as_deref(), Some(MD5_ONLY));
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("blocked.test"), "{:?}", report.warnings);
    }

    /// The engine as the CLI's controller drives it: a candidate with
    /// MD5-only fakes reaches only servers known to be Unix, unless
    /// `forced` (as before the tuner gated its candidates).
    struct Engine {
        active: Option<String>,
        forced: bool,
        os: HashMap<IpAddr, ServerOs>,
    }

    impl BypassController for Engine {
        fn apply(&mut self, strategy: &str) -> anyhow::Result<()> {
            self.active = Some(strategy.to_string());
            Ok(())
        }
        fn clear(&mut self) -> anyhow::Result<()> {
            self.active = None;
            Ok(())
        }
        fn server_os(&mut self, ip: IpAddr) -> Option<ServerOs> {
            self.os.get(&ip).copied()
        }
    }

    /// Tunes `www.wattpad.com` (a Unix server) with the controls
    /// `www.office.com` (Windows) and `www.wikipedia.org` (Unix), on a line
    /// where only MD5-only fakes open Wattpad and such a fake breaks
    /// Office when it gets one.
    fn run_line(candidates: &[&str], forced: bool) -> TuneReport {
        let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
        let addresses =
            HashMap::from([("www.wattpad.com", ip(1)), ("www.office.com", ip(2)), ("www.wikipedia.org", ip(3))]);
        let os = HashMap::from([(ip(1), ServerOs::Unix), (ip(2), ServerOs::Windows), (ip(3), ServerOs::Unix)]);
        let mut opts = options(candidates, true);
        opts.domains = vec!["www.wattpad.com".into()];
        opts.controls = Some(vec!["www.office.com".into(), "www.wikipedia.org".into()]);
        let engine = std::cell::RefCell::new(Engine { active: None, forced, os });
        let mut resolve = |d: &str| addresses.get(d).copied();
        let mut probe = |ip: IpAddr, domain: &str| {
            let engine = engine.borrow();
            let md5 = engine.active.as_deref().is_some_and(md5_only);
            let gets_md5 =
                md5 && (engine.forced || fastdpi_policy::server_os::drops_md5_only(engine.os.get(&ip).copied()));
            let ok = match domain {
                "www.wattpad.com" => gets_md5,
                "www.office.com" => !gets_md5,
                _ => true,
            };
            if ok { ProbeOutcome::Ok { latency_ms: 10, detail: "TLSv1.3".into() } } else { ProbeOutcome::Reset }
        };
        struct Shared<'a>(&'a std::cell::RefCell<Engine>);
        impl BypassController for Shared<'_> {
            fn apply(&mut self, s: &str) -> anyhow::Result<()> {
                self.0.borrow_mut().apply(s)
            }
            fn clear(&mut self) -> anyhow::Result<()> {
                self.0.borrow_mut().clear()
            }
            fn server_os(&mut self, ip: IpAddr) -> Option<ServerOs> {
                self.0.borrow_mut().server_os(ip)
            }
        }
        tune_with(&mut Shared(&engine), &opts, &mut |_| {}, &mut resolve, &mut probe)
    }

    /// An MD5-only winner for a Unix target is not refused because of a
    /// Windows control site: the engine would never send that site the
    /// fake, so it is probed untouched, as auto mode would leave it.
    #[test]
    fn an_md5_only_winner_for_a_unix_target_is_not_refused_for_windows_controls() {
        let candidates = ["split(1)", "fake(ttl=auto, fooling=md5sig) split(1)", MD5_ONLY];
        let report = run_line(&candidates, false);
        assert_eq!(report.controls, ["www.office.com", "www.wikipedia.org"]);
        assert_eq!(report.best.as_deref(), Some(MD5_ONLY), "{report:?}");
        assert!(report.results.iter().all(|r| r.broke.is_empty()), "{:?}", report.results);
        assert!(report.skipped.is_empty() && report.warnings.is_empty(), "{report:?}");

        // Sent to every server, the fake breaks Office: refused.
        let report = run_line(&candidates, true);
        assert_eq!(report.best, None);
        assert_eq!(report.results[2].broke, ["www.office.com"]);
    }

    /// Tunes `blocked.test`, which any candidate unblocks, with the control
    /// site `flaky.test`: it works without bypass, and `control` says
    /// whether each of its probes with a candidate applied works.
    fn run_flaky(opts: &TuneOptions, control: &[bool]) -> (TuneReport, Vec<TuneProgress>) {
        let mut opts = opts.clone();
        opts.domains = vec!["blocked.test".into()];
        opts.controls = Some(vec!["flaky.test".into()]);
        let mut seen = HashMap::<String, usize>::new();
        let mut resolve = |_: &str| Some(IpAddr::from([192, 0, 2, 1]));
        let mut probe = |_: IpAddr, domain: &str| {
            let n = seen.entry(domain.to_string()).or_default();
            *n += 1;
            // The first probe of each site is its baseline.
            let ok = match domain {
                "flaky.test" => *n == 1 || control[*n - 2],
                _ => *n > 1,
            };
            if ok { ProbeOutcome::Ok { latency_ms: 10, detail: "TLSv1.3".into() } } else { ProbeOutcome::Timeout }
        };
        let mut events = Vec::new();
        let report = tune_with(&mut Recorder::default(), &opts, &mut |e| events.push(e), &mut resolve, &mut probe);
        (report, events)
    }

    /// A control site that fails now and then (`outlook.live.com` timing
    /// out) refuses a candidate only when most of its probes fail, and it
    /// gets three of them even with one attempt per domain.
    #[test]
    fn a_flaky_control_site_breaks_a_candidate_only_when_most_probes_fail() {
        let mut opts = options(&["split(1)"], true);
        opts.attempts = 1;
        // The control probes, whether it breaks, and the probes it takes.
        let cases: [(&[bool], bool, usize); 5] = [
            (&[false, true, true], false, 3),
            (&[true, false, true], false, 3),
            (&[true, true], false, 2),
            (&[false, false], true, 2),
            (&[true, false, false], true, 3),
        ];
        for (control, broken, probes) in cases {
            let (report, events) = run_flaky(&opts, control);
            assert_eq!(report.controls, ["flaky.test"]);
            assert_eq!(report.best.is_none(), broken, "{control:?}");
            let expected: &[&str] = if broken { &["flaky.test"] } else { &[] };
            assert_eq!(report.results[0].broke, expected, "{control:?}");
            let controls = events.iter().filter(|e| matches!(e, TuneProgress::ControlProbe { .. })).count();
            assert_eq!(controls, probes, "{control:?}");
        }

        // More attempts, more probes: three failures of five break it.
        let mut opts = options(&["split(1)"], false);
        opts.attempts = 5;
        for (control, broken) in [(&[false, true, false, true, true][..], false), (&[false, true, false, false], true)]
        {
            assert_eq!(run_flaky(&opts, control).0.best.is_none(), broken, "{control:?}");
        }
    }
}

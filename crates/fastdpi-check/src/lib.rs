//! Censorship diagnostics and the strategy auto-tuner.
//!
//! [`check_domain`] answers "is this domain blocked, and how?":
//!
//! 1. **DNS** – resolve with the system resolver, with DNS-over-HTTPS
//!    (Cloudflare `https://1.1.1.1/dns-query` JSON API, fallback Google
//!    `https://8.8.8.8/resolve`) and optionally with a plain resolver on an
//!    alternative port (`77.88.8.8:1253`). If the system answer is empty,
//!    NXDOMAIN, a private/bogon address, or disjoint from DoH *and* TLS to the
//!    system address fails while TLS to the DoH address works, DNS is
//!    considered poisoned.
//! 2. **TLS** – TCP connect to the (trusted) address on 443 and perform a real
//!    rustls handshake with SNI = domain (webpki roots). Outcome classified as
//!    ok / reset / timeout / refused / alert / certificate error.
//! 3. **HTTP** (optional) – `GET /` on port 80 with Host = domain; HTTP
//!    451, block-page text, or a redirect that looks like a block page by
//!    auto mode's rules ([`fastdpi_policy::blockpage`]) marks blocking.
//!    Ordinary redirects to another site (`youtube.com` → `youtu.be`) do not.
//!
//! The verdict combines these into a [`Blocking`] kind and human advice.
//!
//! [`tune::tune`] drives a [`tune::BypassController`] (implemented by the CLI
//! on top of the engine) through candidate strategies and measures which
//! ones make blocked domains reachable.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub mod dns;
pub mod probe;
pub mod tune;
pub mod verdict;

/// Options for checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOptions {
    /// Per-step timeout.
    pub timeout: Duration,
    /// Also resolve via plain DNS on this resolver (e.g. `77.88.8.8:1253`).
    pub alt_dns: Option<SocketAddr>,
    /// Run the TLS probe.
    pub tls: bool,
    /// Run the HTTP probe.
    pub http: bool,
    /// Prefer IPv4 addresses for probes (IPv6 used only if no IPv4).
    pub prefer_ipv4: bool,
    /// Probe attempts per step (best result wins).
    pub attempts: u32,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            alt_dns: Some("77.88.8.8:1253".parse().unwrap()),
            tls: true,
            http: false,
            prefer_ipv4: true,
            attempts: 1,
        }
    }
}

/// Result of one resolution method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution {
    Ok(Vec<IpAddr>),
    NxDomain,
    Failed(String),
    Skipped,
}

impl Resolution {
    pub fn addrs(&self) -> &[IpAddr] {
        match self {
            Resolution::Ok(a) => a,
            _ => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsReport {
    pub system: Resolution,
    pub doh: Resolution,
    pub alt: Resolution,
    /// True when the system resolver looks tampered with.
    pub poisoned: bool,
    /// The address used for probes (DoH > alt > system).
    pub chosen: Option<IpAddr>,
}

/// Outcome of a TLS or HTTP probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeOutcome {
    /// Handshake / request succeeded. `detail` e.g. "TLSv1.3 h2" or "HTTP 200".
    Ok {
        latency_ms: u64,
        detail: String,
    },
    /// Connection reset (typical RST injection).
    Reset,
    /// No answer within the timeout (typical blackholing).
    Timeout,
    /// TCP connection refused.
    Refused,
    /// TCP connect itself failed / timed out (IP-level block).
    ConnectFailed(String),
    /// TLS alert received.
    Alert(String),
    /// Certificate did not validate (possible MITM / block page).
    CertError(String),
    /// HTTP response pointing to a block page.
    BlockPage(String),
    Other(String),
}

impl ProbeOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, ProbeOutcome::Ok { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub addr: SocketAddr,
    pub outcome: ProbeOutcome,
    pub elapsed_ms: u64,
}

/// Overall blocking classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Blocking {
    /// Reachable.
    None,
    /// DNS poisoned but reachable with a trusted address.
    Dns,
    /// TLS handshake reset (SNI-based RST injection).
    SniReset,
    /// TLS handshake silently dropped.
    SniBlackhole,
    /// The IP itself is unreachable.
    Ip,
    /// HTTP redirected to a block page.
    HttpBlockPage,
    /// The plain-HTTP request was reset (RST or FIN after the `Host`
    /// header); TLS to the same address worked or was not probed.
    HttpReset,
    /// The plain-HTTP request got no answer although TCP connected.
    HttpBlackhole,
    /// TLS to the address worked but TCP to port 80 was refused or failed:
    /// the address is reachable, the site just does not answer plain HTTP
    /// from here (no HTTP server, or port 80 filtered). Not an IP block.
    HttpsOnly,
    /// Could not determine (e.g. no network).
    Unknown,
}

impl Blocking {
    /// Short human label.
    pub fn label(&self) -> &'static str {
        match self {
            Blocking::None => "reachable",
            Blocking::Dns => "DNS poisoning",
            Blocking::SniReset => "DPI: TLS reset",
            Blocking::SniBlackhole => "DPI: TLS blackhole",
            Blocking::Ip => "IP block",
            Blocking::HttpBlockPage => "HTTP block page",
            Blocking::HttpReset => "DPI: HTTP reset",
            Blocking::HttpBlackhole => "DPI: HTTP blackhole",
            Blocking::HttpsOnly => "HTTPS only",
            Blocking::Unknown => "unknown",
        }
    }
    /// True when fastdpi can likely help (DNS or DPI interference).
    pub fn bypassable(&self) -> bool {
        matches!(
            self,
            Blocking::Dns
                | Blocking::SniReset
                | Blocking::SniBlackhole
                | Blocking::HttpBlockPage
                | Blocking::HttpReset
                | Blocking::HttpBlackhole
        )
    }
    /// True when the verdict counts as "looks blocked": everything except a
    /// reachable site and one that works over HTTPS without plain HTTP.
    pub fn looks_blocked(&self) -> bool {
        !matches!(self, Blocking::None | Blocking::HttpsOnly)
    }
}

/// Full report for one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainReport {
    pub domain: String,
    pub dns: DnsReport,
    pub tls: Option<ProbeResult>,
    pub http: Option<ProbeResult>,
    pub blocking: Blocking,
    /// Human-readable advice lines (English).
    pub advice: Vec<String>,
}

/// Runs the full check for one domain (blocking; uses threads internally for
/// the resolvers).
pub fn check_domain(domain: &str, opts: &CheckOptions) -> DomainReport {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut report = resolve_all(&domain, opts);

    let attempts = opts.attempts.max(1);
    let best_of = |probe: &dyn Fn() -> ProbeResult| -> ProbeResult {
        let mut best = probe();
        for _ in 1..attempts {
            if best.outcome.is_ok() {
                break;
            }
            best = probe();
        }
        best
    };

    let chosen = report.chosen;
    let tls = match (opts.tls, chosen) {
        (true, Some(ip)) => Some(best_of(&|| probe::probe_tls(SocketAddr::new(ip, 443), &domain, opts.timeout))),
        _ => None,
    };
    let http = match (opts.http, chosen) {
        (true, Some(ip)) => Some(best_of(&|| probe::probe_http(SocketAddr::new(ip, 80), &domain, opts.timeout))),
        _ => None,
    };

    // A system answer that merely differs from DoH (CDNs!) only counts as
    // poisoning when the system address fails where the trusted one works.
    if !report.poisoned
        && verdict::disjoint(&report)
        && let Some(trusted) = &tls
        && trusted.outcome.is_ok()
        && let Some(system_ip) = report.system.addrs().iter().copied().find(|ip| !verdict::is_bogon(*ip))
    {
        report.poisoned = !probe::probe_tls(SocketAddr::new(system_ip, 443), &domain, opts.timeout).outcome.is_ok();
    }

    let blocking = verdict::classify(&report, tls.as_ref(), http.as_ref());
    let advice = verdict::advice(&domain, blocking, &report);
    DomainReport { domain, dns: report, tls, http, blocking, advice }
}

/// Runs the three resolvers in parallel and picks the probe address.
fn resolve_all(domain: &str, opts: &CheckOptions) -> DnsReport {
    let (system, doh, alt) = std::thread::scope(|s| {
        let system = s.spawn(|| dns::resolve_system(domain, opts.timeout));
        let doh = s.spawn(|| dns::resolve_doh(domain, opts.timeout));
        let alt = s.spawn(|| match opts.alt_dns {
            Some(server) => dns::resolve_udp(domain, server, opts.timeout),
            None => Resolution::Skipped,
        });
        let join = |h: std::thread::ScopedJoinHandle<'_, Resolution>| {
            h.join().unwrap_or_else(|_| Resolution::Failed("resolver panicked".into()))
        };
        (join(system), join(doh), join(alt))
    });
    let mut report = DnsReport { system, doh, alt, poisoned: false, chosen: None };
    report.poisoned = verdict::obviously_poisoned(&report);
    report.chosen = verdict::choose_address(&report, opts.prefer_ipv4);
    report
}

/// Most domains are checked in parallel; more threads mostly add noise to
/// the timing-based verdicts.
const MAX_PARALLEL_CHECKS: usize = 8;

/// Checks several domains concurrently (bounded parallelism, results in
/// input order).
pub fn check_many(domains: &[String], opts: &CheckOptions) -> Vec<DomainReport> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<DomainReport>>> = domains.iter().map(|_| Default::default()).collect();
    std::thread::scope(|s| {
        for _ in 0..MAX_PARALLEL_CHECKS.min(domains.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(domain) = domains.get(i) else { break };
                    let report = check_domain(domain, opts);
                    *results[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
                }
            });
        }
    });
    results
        .into_iter()
        .zip(domains)
        .map(|(slot, domain)| {
            slot.into_inner().unwrap_or_else(|e| e.into_inner()).unwrap_or_else(|| unknown_report(domain))
        })
        .collect()
}

/// Placeholder for a check that did not complete (a worker panicked).
fn unknown_report(domain: &str) -> DomainReport {
    let dns = DnsReport {
        system: Resolution::Skipped,
        doh: Resolution::Skipped,
        alt: Resolution::Skipped,
        poisoned: false,
        chosen: None,
    };
    let advice = verdict::advice(domain, Blocking::Unknown, &dns);
    DomainReport { domain: domain.to_string(), dns, tls: None, http: None, blocking: Blocking::Unknown, advice }
}

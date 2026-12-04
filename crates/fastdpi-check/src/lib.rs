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
//! 3. **HTTP** (optional) – `GET /` on port 80 with Host = domain; a
//!    redirect to a different host or a known block page marks blocking.
//!
//! The verdict combines these into a [`Blocking`] kind and human advice.
//!
//! [`tune::tune`] drives a [`tune::BypassController`] (implemented by the CLI
//! on top of the engine) through candidate strategies and measures which
//! ones make blocked domains reachable.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread;
use std::time::Duration;

pub mod dns;
pub mod probe;
pub mod tune;
mod util;
mod verdict;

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
            Blocking::Unknown => "unknown",
        }
    }
    /// True when fastdpi can likely help (DNS or DPI interference).
    pub fn bypassable(&self) -> bool {
        matches!(
            self,
            Blocking::Dns | Blocking::SniReset | Blocking::SniBlackhole | Blocking::HttpBlockPage
        )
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

/// Normalises user input to a bare host name: trims whitespace, strips a
/// URL scheme, user info, path / query / fragment and port, removes the
/// trailing dot and lowercases. IPv6 literals may be given in brackets.
///
/// `"https://Discord.com:443/app"` becomes `"discord.com"`.
pub fn normalize_domain(input: &str) -> String {
    let mut s = input.trim();
    if let Some((scheme, rest)) = s.split_once("://")
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        s = rest;
    }
    s = s.split(['/', '?', '#']).next().unwrap_or("");
    s = s.rsplit('@').next().unwrap_or(s);
    let host = if let Some(bracketed) = s.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else if s.matches(':').count() == 1 {
        // host:port (a bare IPv6 literal has several colons)
        s.split(':').next().unwrap_or("")
    } else {
        s
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Maximum number of domains checked concurrently by [`check_many`].
const CHECK_PARALLELISM: usize = 8;

/// Runs the three resolvers concurrently: (system, DoH, alternative).
fn resolve_all(
    host: &str,
    alt_dns: Option<SocketAddr>,
    timeout: Duration,
) -> (Resolution, Resolution, Resolution) {
    let internal = || Resolution::Failed("internal error: resolver panicked".into());
    thread::scope(|s| {
        let system = s.spawn(|| dns::resolve_system(host, timeout));
        let alt = alt_dns.map(|server| s.spawn(move || dns::resolve_udp(host, server, timeout)));
        let doh = catch_unwind(AssertUnwindSafe(|| dns::resolve_doh(host, timeout)))
            .unwrap_or_else(|_| internal());
        let system = system.join().unwrap_or_else(|_| internal());
        let alt = alt.map_or(Resolution::Skipped, |h| {
            h.join().unwrap_or_else(|_| internal())
        });
        (system, doh, alt)
    })
}

/// Preference order of probe outcomes when several attempts were made:
/// success, then the most informative failure.
fn outcome_rank(outcome: &ProbeOutcome) -> u8 {
    match outcome {
        ProbeOutcome::Ok { .. } => 0,
        ProbeOutcome::BlockPage(_) | ProbeOutcome::CertError(_) | ProbeOutcome::Alert(_) => 1,
        ProbeOutcome::Reset => 2,
        ProbeOutcome::Timeout => 3,
        ProbeOutcome::Refused => 4,
        ProbeOutcome::ConnectFailed(_) => 5,
        ProbeOutcome::Other(_) => 6,
    }
}

/// Runs `probe` up to `attempts` times, stopping at the first success, and
/// returns the best result.
fn best_of(attempts: u32, mut probe: impl FnMut() -> ProbeResult) -> ProbeResult {
    let mut best = probe();
    for _ in 1..attempts {
        if best.outcome.is_ok() {
            break;
        }
        let next = probe();
        if outcome_rank(&next.outcome) < outcome_rank(&best.outcome) {
            best = next;
        }
    }
    best
}

/// Result used when a probe panicked (a bug, not a network condition).
fn panicked_probe(addr: SocketAddr) -> ProbeResult {
    ProbeResult {
        addr,
        outcome: ProbeOutcome::Other("internal error: probe panicked".into()),
        elapsed_ms: 0,
    }
}

/// Runs the full check for one domain (blocking; uses threads internally for
/// the resolvers).
///
/// `domain` may also be a URL or `host:port`; it is normalised with
/// [`normalize_domain`] and the report carries the normalised name. The
/// resolvers run concurrently, then the TLS probe (plus a second TLS probe to
/// the system resolver's address when it disagrees with DoH) and the HTTP
/// probe run concurrently.
pub fn check_domain(domain: &str, opts: &CheckOptions) -> DomainReport {
    let host = normalize_domain(domain);
    let timeout = util::clamp_timeout(opts.timeout);
    let attempts = opts.attempts.max(1);

    let literal = host.parse::<IpAddr>().ok();
    let (system, doh, alt) = match literal {
        Some(ip) => (
            Resolution::Ok(vec![ip]),
            Resolution::Skipped,
            Resolution::Skipped,
        ),
        None => resolve_all(&host, opts.alt_dns, timeout),
    };
    let network_ok = literal.is_some() || verdict::network_ok(&doh, &alt);
    let mut poison = match literal {
        Some(_) => None,
        None => verdict::static_poisoning(&system, &doh, &alt),
    };
    let chosen = verdict::choose_addr(&system, &doh, &alt, opts.prefer_ipv4);
    let mismatch_addr = if opts.tls && poison.is_none() && literal.is_none() {
        verdict::mismatch_candidate(&system, &doh, &alt, opts.prefer_ipv4)
    } else {
        None
    };

    let (tls, system_tls, http) = match chosen {
        None => (None, None, None),
        Some(ip) => {
            let host = host.as_str();
            let tls_addr = SocketAddr::new(ip, 443);
            let http_addr = SocketAddr::new(ip, 80);
            let tls_probe = move |addr: SocketAddr| {
                move || best_of(attempts, || probe::probe_tls(addr, host, timeout))
            };
            thread::scope(|s| {
                let tls = opts.tls.then(|| s.spawn(tls_probe(tls_addr)));
                let system_tls = mismatch_addr.map(|sys_ip| {
                    let addr = SocketAddr::new(sys_ip, 443);
                    (s.spawn(tls_probe(addr)), addr)
                });
                let http = opts.http.then(|| {
                    catch_unwind(AssertUnwindSafe(|| {
                        best_of(attempts, || probe::probe_http(http_addr, host, timeout))
                    }))
                    .unwrap_or_else(|_| panicked_probe(http_addr))
                });
                let tls = tls.map(|h| h.join().unwrap_or_else(|_| panicked_probe(tls_addr)));
                let system_tls =
                    system_tls.map(|(h, addr)| h.join().unwrap_or_else(|_| panicked_probe(addr)));
                (tls, system_tls, http)
            })
        }
    };

    if poison.is_none()
        && let (Some(sys), Some(trusted)) = (&system_tls, &tls)
    {
        poison = verdict::mismatch_poisoning(sys, trusted);
    }

    let dns = DnsReport {
        system,
        doh,
        alt,
        poisoned: poison.is_some(),
        chosen,
    };
    let blocking = verdict::classify(
        &dns,
        tls.as_ref().map(|p| &p.outcome),
        http.as_ref().map(|p| &p.outcome),
        network_ok,
    );
    let advice = verdict::advise(&verdict::AdviceInput {
        domain: &host,
        dns: &dns,
        poison: poison.as_ref(),
        tls: tls.as_ref(),
        http: http.as_ref(),
        blocking,
        network_ok,
    });
    DomainReport {
        domain: host,
        dns,
        tls,
        http,
        blocking,
        advice,
    }
}

/// Report used when checking a domain failed internally (a bug, not a
/// network condition).
fn internal_error_report(domain: &str) -> DomainReport {
    DomainReport {
        domain: normalize_domain(domain),
        dns: DnsReport {
            system: Resolution::Failed("internal error".into()),
            doh: Resolution::Skipped,
            alt: Resolution::Skipped,
            poisoned: false,
            chosen: None,
        },
        tls: None,
        http: None,
        blocking: Blocking::Unknown,
        advice: vec!["Internal error while checking this domain; please report it.".into()],
    }
}

/// Checks several domains concurrently (bounded parallelism, results in
/// input order).
///
/// At most eight domains are in flight at once; a failure while checking one
/// domain never affects the others.
pub fn check_many(domains: &[String], opts: &CheckOptions) -> Vec<DomainReport> {
    util::bounded_map(domains, CHECK_PARALLELISM, |domain| {
        check_domain(domain, opts)
    })
    .into_iter()
    .zip(domains)
    .map(|(report, domain)| report.unwrap_or_else(|| internal_error_report(domain)))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_inputs() {
        assert_eq!(normalize_domain("discord.com"), "discord.com");
        assert_eq!(normalize_domain("  Discord.COM. "), "discord.com");
        assert_eq!(
            normalize_domain("https://discord.com/app?x=1#y"),
            "discord.com"
        );
        assert_eq!(
            normalize_domain("http://user:pw@www.example.com:8080/a"),
            "www.example.com"
        );
        assert_eq!(normalize_domain("example.com:443"), "example.com");
        assert_eq!(normalize_domain("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(normalize_domain("https://[::1]/"), "::1");
        assert_eq!(normalize_domain("2001:db8::1"), "2001:db8::1");
        assert_eq!(normalize_domain("1.1.1.1"), "1.1.1.1");
        assert_eq!(normalize_domain(""), "");
        assert_eq!(normalize_domain("://"), "");
    }

    #[test]
    fn best_of_prefers_success_and_stops() {
        let addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let mut calls = 0;
        let seq = [
            ProbeOutcome::Timeout,
            ProbeOutcome::Reset,
            ProbeOutcome::Ok {
                latency_ms: 1,
                detail: "x".into(),
            },
        ];
        let r = best_of(5, || {
            let outcome = seq[calls].clone();
            calls += 1;
            ProbeResult {
                addr,
                outcome,
                elapsed_ms: 1,
            }
        });
        assert!(r.outcome.is_ok());
        assert_eq!(calls, 3);

        let mut calls = 0;
        let seq = [
            ProbeOutcome::Timeout,
            ProbeOutcome::Reset,
            ProbeOutcome::ConnectFailed("x".into()),
        ];
        let r = best_of(3, || {
            let outcome = seq[calls].clone();
            calls += 1;
            ProbeResult {
                addr,
                outcome,
                elapsed_ms: 1,
            }
        });
        assert_eq!(r.outcome, ProbeOutcome::Reset);
        assert_eq!(calls, 3);
    }

    #[test]
    fn ip_literal_skips_dns() {
        // Probes disabled: no network needed.
        let opts = CheckOptions {
            tls: false,
            http: false,
            alt_dns: None,
            ..CheckOptions::default()
        };
        let report = check_domain("192.0.2.1", &opts);
        assert_eq!(report.domain, "192.0.2.1");
        assert_eq!(report.dns.doh, Resolution::Skipped);
        assert_eq!(report.dns.chosen, Some("192.0.2.1".parse().unwrap()));
        assert!(!report.dns.poisoned);
        assert_eq!(report.blocking, Blocking::None);
        assert!(!report.advice.is_empty());
    }

    #[test]
    fn check_many_empty_and_order() {
        assert!(check_many(&[], &CheckOptions::default()).is_empty());
        let opts = CheckOptions {
            tls: false,
            http: false,
            alt_dns: None,
            ..CheckOptions::default()
        };
        let domains: Vec<String> = (1..=12).map(|i| format!("192.0.2.{i}")).collect();
        let reports = check_many(&domains, &opts);
        let names: Vec<&str> = reports.iter().map(|r| r.domain.as_str()).collect();
        let expected: Vec<&str> = domains.iter().map(String::as_str).collect();
        assert_eq!(names, expected);
    }

    #[test]
    fn report_serializes() {
        let report = internal_error_report("x.com");
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"blocking\":\"unknown\""));
        let back: DomainReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
    }
}

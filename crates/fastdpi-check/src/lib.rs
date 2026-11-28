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
use std::time::Duration;

pub mod dns;
pub mod probe;
pub mod tune;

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
    Ok { latency_ms: u64, detail: String },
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
        matches!(self, Blocking::Dns | Blocking::SniReset | Blocking::SniBlackhole | Blocking::HttpBlockPage)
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
    let _ = (domain, opts);
    todo!("fastdpi-check: check_domain")
}

/// Checks several domains concurrently (bounded parallelism, results in
/// input order).
pub fn check_many(domains: &[String], opts: &CheckOptions) -> Vec<DomainReport> {
    let _ = (domains, opts);
    todo!("fastdpi-check: check_many")
}

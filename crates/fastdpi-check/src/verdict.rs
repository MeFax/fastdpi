//! Pure decision logic: DNS poisoning heuristics, address selection,
//! blocking classification and advice. No I/O happens here, which keeps the
//! rules exhaustively unit-testable.

use crate::util::pick_addr;
use crate::{Blocking, DnsReport, ProbeOutcome, ProbeResult, Resolution};
use std::fmt;
use std::net::IpAddr;

/// Why the system resolver is considered poisoned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PoisonReason {
    /// System says NXDOMAIN while a trusted resolver has addresses.
    NxDomain,
    /// System returned no addresses while a trusted resolver has some.
    Empty,
    /// System lookup failed / timed out while a trusted resolver answered.
    Failed(String),
    /// System returned a sinkhole / private address the trusted resolvers
    /// do not know about.
    Sinkhole(IpAddr),
    /// System answer is disjoint from the trusted one, TLS to the system
    /// address fails while TLS to the trusted address works.
    Mismatch { system: IpAddr, trusted: IpAddr },
}

impl fmt::Display for PoisonReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PoisonReason::NxDomain => {
                f.write_str("the system resolver answers NXDOMAIN while DoH resolves the name")
            }
            PoisonReason::Empty => {
                f.write_str("the system resolver returns no addresses while DoH does")
            }
            PoisonReason::Failed(e) => {
                write!(f, "the system resolver fails ({e}) while DoH answers")
            }
            PoisonReason::Sinkhole(ip) => {
                write!(f, "the system resolver returns the sinkhole address {ip}")
            }
            PoisonReason::Mismatch { system, trusted } => write!(
                f,
                "the system resolver returns {system}, which fails TLS, while the DoH address {trusted} works"
            ),
        }
    }
}

/// Addresses an ISP resolver hands out instead of the real answer: the
/// unspecified / loopback / private / CGNAT / link-local / multicast ranges.
pub(crate) fn is_sinkhole(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 0
                || a == 127
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || a >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_sinkhole(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_unspecified()
                || v6.is_loopback()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first & 0xff00) == 0xff00
        }
    }
}

/// True when the resolver gave an authoritative answer (addresses or
/// NXDOMAIN), i.e. it is reachable.
fn answered(r: &Resolution) -> bool {
    matches!(r, Resolution::Ok(_) | Resolution::NxDomain)
}

/// A trusted resolver (DoH or the alternative plain resolver) answered, which
/// proves basic network connectivity.
pub(crate) fn network_ok(doh: &Resolution, alt: &Resolution) -> bool {
    answered(doh) || answered(alt)
}

/// Trusted addresses: DoH, falling back to the alternative resolver.
pub(crate) fn trusted_addrs<'a>(doh: &'a Resolution, alt: &'a Resolution) -> &'a [IpAddr] {
    if doh.addrs().is_empty() {
        alt.addrs()
    } else {
        doh.addrs()
    }
}

/// Poisoning rules that need no probing: the system answer is NXDOMAIN /
/// empty / a failure while a trusted resolver has addresses, or contains a
/// sinkhole address the trusted resolvers do not return.
pub(crate) fn static_poisoning(
    system: &Resolution,
    doh: &Resolution,
    alt: &Resolution,
) -> Option<PoisonReason> {
    let trusted = trusted_addrs(doh, alt);
    let trusted_has = !trusted.is_empty();
    match system {
        Resolution::Ok(addrs) if addrs.is_empty() => trusted_has.then_some(PoisonReason::Empty),
        Resolution::Ok(addrs) => {
            let known = |ip: &IpAddr| doh.addrs().contains(ip) || alt.addrs().contains(ip);
            addrs
                .iter()
                .copied()
                .find(|ip| is_sinkhole(*ip) && !known(ip))
                .map(PoisonReason::Sinkhole)
        }
        Resolution::NxDomain => trusted_has.then_some(PoisonReason::NxDomain),
        Resolution::Failed(e) => trusted_has.then(|| PoisonReason::Failed(e.clone())),
        Resolution::Skipped => None,
    }
}

/// Both non-empty and without a common address.
pub(crate) fn disjoint(a: &[IpAddr], b: &[IpAddr]) -> bool {
    !a.is_empty() && !b.is_empty() && !a.iter().any(|ip| b.contains(ip))
}

/// The system address to probe for the mismatch rule, when the system answer
/// is disjoint from the trusted one.
pub(crate) fn mismatch_candidate(
    system: &Resolution,
    doh: &Resolution,
    alt: &Resolution,
    prefer_ipv4: bool,
) -> Option<IpAddr> {
    let trusted = trusted_addrs(doh, alt);
    if disjoint(system.addrs(), trusted) {
        pick_addr(system.addrs(), prefer_ipv4)
    } else {
        None
    }
}

/// Mismatch rule: TLS to the system address fails while TLS to the trusted
/// address succeeds.
pub(crate) fn mismatch_poisoning(
    system_probe: &ProbeResult,
    trusted_probe: &ProbeResult,
) -> Option<PoisonReason> {
    (!system_probe.outcome.is_ok() && trusted_probe.outcome.is_ok()).then(|| {
        PoisonReason::Mismatch {
            system: system_probe.addr.ip(),
            trusted: trusted_probe.addr.ip(),
        }
    })
}

/// The address used for probes: DoH > alt > system (never a sinkhole from
/// the system resolver).
pub(crate) fn choose_addr(
    system: &Resolution,
    doh: &Resolution,
    alt: &Resolution,
    prefer_ipv4: bool,
) -> Option<IpAddr> {
    pick_addr(doh.addrs(), prefer_ipv4)
        .or_else(|| pick_addr(alt.addrs(), prefer_ipv4))
        .or_else(|| {
            let clean: Vec<IpAddr> = system
                .addrs()
                .iter()
                .copied()
                .filter(|ip| !is_sinkhole(*ip))
                .collect();
            pick_addr(&clean, prefer_ipv4)
        })
}

/// Blocking kind implied by one failed probe (`None` = success).
fn failure_kind(outcome: &ProbeOutcome, network_ok: bool) -> Option<Blocking> {
    match outcome {
        ProbeOutcome::Ok { .. } => None,
        ProbeOutcome::Reset => Some(Blocking::SniReset),
        ProbeOutcome::Timeout => Some(Blocking::SniBlackhole),
        ProbeOutcome::Refused | ProbeOutcome::ConnectFailed(_) => Some(if network_ok {
            Blocking::Ip
        } else {
            Blocking::Unknown
        }),
        ProbeOutcome::BlockPage(_) => Some(Blocking::HttpBlockPage),
        ProbeOutcome::Alert(_) | ProbeOutcome::CertError(_) | ProbeOutcome::Other(_) => {
            Some(Blocking::Unknown)
        }
    }
}

/// Combines the DNS report and probe outcomes into one verdict.
///
/// * TLS works → `None` / `Dns` (or `HttpBlockPage` if plain HTTP is
///   answered with a block page).
/// * TLS fails → reset / blackhole / IP; an inconclusive TLS failure (alert,
///   certificate, other) defers to an HTTP block page.
/// * Only HTTP probed → the HTTP outcome decides.
/// * Nothing probed → DNS alone decides.
pub(crate) fn classify(
    dns: &DnsReport,
    tls: Option<&ProbeOutcome>,
    http: Option<&ProbeOutcome>,
    network_ok: bool,
) -> Blocking {
    if dns.chosen.is_none() {
        return if dns.poisoned {
            Blocking::Dns
        } else {
            Blocking::Unknown
        };
    }
    let base = if dns.poisoned {
        Blocking::Dns
    } else {
        Blocking::None
    };
    let tls_kind = tls.map(|o| failure_kind(o, network_ok));
    let http_kind = http.map(|o| failure_kind(o, network_ok));
    match (tls_kind, http_kind) {
        (Some(None), Some(Some(Blocking::HttpBlockPage))) => Blocking::HttpBlockPage,
        (Some(None), _) => base,
        (Some(Some(Blocking::Unknown)), Some(Some(Blocking::HttpBlockPage))) => {
            Blocking::HttpBlockPage
        }
        (Some(Some(kind)), _) => kind,
        (None, Some(Some(kind))) => kind,
        (None, Some(None)) | (None, None) => base,
    }
}

/// Everything advice generation looks at.
pub(crate) struct AdviceInput<'a> {
    pub domain: &'a str,
    pub dns: &'a DnsReport,
    pub poison: Option<&'a PoisonReason>,
    pub tls: Option<&'a ProbeResult>,
    pub http: Option<&'a ProbeResult>,
    pub blocking: Blocking,
    pub network_ok: bool,
}

/// Short phrase for a failed connection attempt.
fn connect_failure(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::Refused => "connection refused".into(),
        ProbeOutcome::ConnectFailed(e) => e.clone(),
        ProbeOutcome::Reset => "connection reset".into(),
        ProbeOutcome::Timeout => "no answer".into(),
        ProbeOutcome::Alert(a) => format!("TLS alert {a}"),
        ProbeOutcome::CertError(e) => format!("certificate error: {e}"),
        ProbeOutcome::BlockPage(d) => format!("block page: {d}"),
        ProbeOutcome::Other(e) => e.clone(),
        ProbeOutcome::Ok { detail, .. } => detail.clone(),
    }
}

/// Human-readable advice lines (English) for a report.
pub(crate) fn advise(input: &AdviceInput<'_>) -> Vec<String> {
    let AdviceInput {
        domain,
        dns,
        poison,
        tls,
        http,
        blocking,
        network_ok,
    } = *input;
    let mut lines = Vec::new();
    let auto_tls = format!("`fastdpi auto {domain}`");
    let auto_http = format!("`fastdpi auto {domain} --protocol http`");

    // --- DNS -------------------------------------------------------------
    if dns.poisoned {
        let reason = poison.map_or_else(
            || "the system resolver answer looks tampered with".to_owned(),
            |r| r.to_string(),
        );
        lines.push(format!(
            "DNS is poisoned ({reason}): enable [dns] mode = \"redirect\" in your profile or use DoH \
             (DNS-over-HTTPS) in your browser/OS."
        ));
    } else if matches!(dns.system, Resolution::NxDomain)
        && matches!(
            dns.doh,
            Resolution::NxDomain | Resolution::Skipped | Resolution::Failed(_)
        )
        && dns.chosen.is_none()
    {
        lines.push(format!(
            "{domain} does not exist (NXDOMAIN): check the spelling."
        ));
    }
    if let Resolution::Failed(e) = &dns.doh {
        lines.push(format!(
            "DNS-over-HTTPS (1.1.1.1, 8.8.8.8) is unreachable ({e}); DoH servers may be blocked on this network."
        ));
    }
    if dns.chosen.is_some()
        && trusted_addrs(&dns.doh, &dns.alt).is_empty()
        && !matches!(dns.doh, Resolution::Skipped)
    {
        lines.push(
            "No trusted resolver answered; probes used the system resolver's address, which may itself be poisoned."
                .into(),
        );
    }

    let tls_failed = tls.filter(|p| !p.outcome.is_ok());
    let http_failed = http.filter(|p| !p.outcome.is_ok());
    let success = tls
        .filter(|p| p.outcome.is_ok())
        .or_else(|| http.filter(|p| p.outcome.is_ok()));

    // --- Verdict ---------------------------------------------------------
    match blocking {
        Blocking::None => match success {
            Some(ProbeResult {
                outcome: ProbeOutcome::Ok { detail, latency_ms },
                ..
            }) => {
                lines.push(format!(
                    "{domain} is reachable without bypass ({detail}, {latency_ms} ms)."
                ));
            }
            _ => lines.push(
                "Only DNS was checked (TLS/HTTP probes disabled); no DNS tampering found.".into(),
            ),
        },
        Blocking::Dns => {
            if success.is_some() {
                lines.push("With the trusted address the site is reachable, so fixing DNS alone should be enough.".into());
            }
        }
        Blocking::SniReset => {
            if tls_failed.is_some() {
                lines.push(format!(
                    "TLS is reset after ClientHello: SNI-based DPI, run {auto_tls}."
                ));
            } else {
                lines.push(format!(
                    "The plain HTTP request is reset: Host-based DPI, run {auto_http}."
                ));
            }
        }
        Blocking::SniBlackhole => {
            if tls_failed.is_some() {
                lines.push(format!(
                    "TLS ClientHello gets no answer (silently dropped): SNI-based DPI blackholing, run {auto_tls}."
                ));
            } else {
                lines.push(format!("The plain HTTP request gets no answer: Host-based DPI blackholing, run {auto_http}."));
            }
        }
        Blocking::Ip => {
            let probe = tls_failed.or(http_failed);
            let (addr, why) = probe.map_or_else(
                || ("the server".to_owned(), "unreachable".to_owned()),
                |p| (p.addr.to_string(), connect_failure(&p.outcome)),
            );
            lines.push(format!(
                "TCP connection to {addr} failed ({why}): the IP address itself is blocked; DPI bypass cannot help, \
                 use a VPN or proxy."
            ));
        }
        Blocking::HttpBlockPage => {
            let detail = http_failed
                .map_or_else(|| "block page".to_owned(), |p| connect_failure(&p.outcome));
            lines.push(format!("Plain HTTP is answered with a block page ({detail}): Host-based DPI, run {auto_http}."));
            if tls.is_some_and(|p| p.outcome.is_ok()) {
                lines.push("HTTPS works, so https:// links are unaffected.".into());
            }
        }
        Blocking::Unknown => {
            if dns.chosen.is_none() {
                if !network_ok && !matches!(dns.system, Resolution::Ok(_)) {
                    lines.push("No resolver answered: check your network connection.".into());
                } else if !matches!(dns.system, Resolution::NxDomain) {
                    lines.push(format!("Could not obtain an address for {domain}."));
                }
            }
            match tls_failed.map(|p| (&p.outcome, p.addr)) {
                Some((ProbeOutcome::CertError(e), _)) => lines.push(format!(
                    "The TLS certificate did not validate ({e}): the connection may be intercepted (MITM block page) \
                     or the site is misconfigured; try {auto_tls}."
                )),
                Some((ProbeOutcome::Alert(a), _)) => lines.push(format!(
                    "The server answered the ClientHello with TLS alert {a}: possibly injected by DPI; try {auto_tls}."
                )),
                Some((outcome @ (ProbeOutcome::Refused | ProbeOutcome::ConnectFailed(_)), addr)) => lines.push(format!(
                    "TCP connection to {addr} failed ({}) and no trusted resolver answered: check your network \
                     connection.",
                    connect_failure(outcome)
                )),
                Some((outcome, _)) => lines.push(format!("TLS probe failed: {}.", connect_failure(outcome))),
                None => {
                    if let Some(p) = http_failed {
                        lines.push(format!("HTTP probe failed: {}.", connect_failure(&p.outcome)));
                    }
                }
            }
        }
    }

    // Plain-HTTP interference while HTTPS works (verdict stays reachable).
    if matches!(blocking, Blocking::None | Blocking::Dns)
        && tls.is_some_and(|p| p.outcome.is_ok())
        && let Some(p) = http_failed
    {
        lines.push(format!(
            "Plain HTTP fails ({}) while HTTPS works: Host-based DPI on port 80; run {auto_http} if you need plain HTTP.",
            connect_failure(&p.outcome)
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ok(addrs: &[&str]) -> Resolution {
        Resolution::Ok(addrs.iter().map(|a| ip(a)).collect())
    }

    fn probe(addr: &str, outcome: ProbeOutcome) -> ProbeResult {
        ProbeResult {
            addr: SocketAddr::new(ip(addr), 443),
            outcome,
            elapsed_ms: 10,
        }
    }

    fn good() -> ProbeOutcome {
        ProbeOutcome::Ok {
            latency_ms: 42,
            detail: "TLSv1.3 h2".into(),
        }
    }

    fn report(poisoned: bool, chosen: Option<&str>) -> DnsReport {
        DnsReport {
            system: ok(&["1.2.3.4"]),
            doh: ok(&["1.2.3.4"]),
            alt: Resolution::Skipped,
            poisoned,
            chosen: chosen.map(ip),
        }
    }

    #[test]
    fn sinkhole_ranges() {
        for s in [
            "0.0.0.0",
            "127.0.0.1",
            "127.255.0.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_sinkhole(ip(s)), "{s}");
        }
        for s in [
            "1.1.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "195.175.254.2",
            "2606:4700::1111",
        ] {
            assert!(!is_sinkhole(ip(s)), "{s}");
        }
    }

    #[test]
    fn static_poisoning_rules() {
        let doh = ok(&["93.184.215.14"]);
        let none = Resolution::Skipped;
        assert_eq!(
            static_poisoning(&Resolution::NxDomain, &doh, &none),
            Some(PoisonReason::NxDomain)
        );
        assert_eq!(
            static_poisoning(&ok(&[]), &doh, &none),
            Some(PoisonReason::Empty)
        );
        assert_eq!(
            static_poisoning(&Resolution::Failed("timeout".into()), &doh, &none),
            Some(PoisonReason::Failed("timeout".into()))
        );
        assert_eq!(
            static_poisoning(&ok(&["0.0.0.0"]), &doh, &none),
            Some(PoisonReason::Sinkhole(ip("0.0.0.0")))
        );
        assert_eq!(
            static_poisoning(&ok(&["93.184.215.14", "10.0.0.1"]), &doh, &none),
            Some(PoisonReason::Sinkhole(ip("10.0.0.1")))
        );
        // Same answer: clean.
        assert_eq!(static_poisoning(&ok(&["93.184.215.14"]), &doh, &none), None);
        // Different public answer (CDN): not poisoned by static rules.
        assert_eq!(static_poisoning(&ok(&["1.2.3.4"]), &doh, &none), None);
        // Domain genuinely resolving to a private address everywhere.
        assert_eq!(
            static_poisoning(&ok(&["127.0.0.1"]), &ok(&["127.0.0.1"]), &none),
            None
        );
        // Sinkhole with no trusted reference is still flagged.
        assert_eq!(
            static_poisoning(&ok(&["127.0.0.1"]), &Resolution::Failed("x".into()), &none),
            Some(PoisonReason::Sinkhole(ip("127.0.0.1")))
        );
    }

    #[test]
    fn static_poisoning_needs_trusted_evidence() {
        let failed = Resolution::Failed("down".into());
        // Name does not exist anywhere.
        assert_eq!(
            static_poisoning(
                &Resolution::NxDomain,
                &Resolution::NxDomain,
                &Resolution::NxDomain
            ),
            None
        );
        // No trusted resolver available.
        assert_eq!(
            static_poisoning(&Resolution::NxDomain, &failed, &Resolution::Skipped),
            None
        );
        assert_eq!(static_poisoning(&ok(&[]), &failed, &failed), None);
        assert_eq!(static_poisoning(&failed, &failed, &failed), None);
        // Alternative resolver counts as trusted when DoH fails.
        assert_eq!(
            static_poisoning(&Resolution::NxDomain, &failed, &ok(&["8.8.4.4"])),
            Some(PoisonReason::NxDomain)
        );
        assert_eq!(
            static_poisoning(&Resolution::Skipped, &ok(&["1.1.1.1"]), &failed),
            None
        );
    }

    #[test]
    fn mismatch_rule() {
        let system = ok(&["195.175.254.2"]);
        let doh = ok(&["162.159.128.233", "162.159.130.233"]);
        assert!(disjoint(system.addrs(), doh.addrs()));
        assert_eq!(
            mismatch_candidate(&system, &doh, &Resolution::Skipped, true),
            Some(ip("195.175.254.2"))
        );
        assert_eq!(
            mismatch_candidate(&doh, &doh, &Resolution::Skipped, true),
            None
        );
        assert_eq!(
            mismatch_candidate(&ok(&[]), &doh, &Resolution::Skipped, true),
            None
        );

        let sys_probe = probe("195.175.254.2", ProbeOutcome::Reset);
        let trusted_probe = probe("162.159.128.233", good());
        assert_eq!(
            mismatch_poisoning(&sys_probe, &trusted_probe),
            Some(PoisonReason::Mismatch {
                system: ip("195.175.254.2"),
                trusted: ip("162.159.128.233")
            })
        );
        // Both fail: DPI, not DNS.
        assert_eq!(
            mismatch_poisoning(&sys_probe, &probe("162.159.128.233", ProbeOutcome::Reset)),
            None
        );
        // Both work: CDN geo-DNS.
        assert_eq!(
            mismatch_poisoning(&probe("195.175.254.2", good()), &trusted_probe),
            None
        );
        assert!(!disjoint(&[ip("1.1.1.1"), ip("2.2.2.2")], &[ip("2.2.2.2")]));
    }

    #[test]
    fn address_choice() {
        let system = ok(&["0.0.0.0", "5.5.5.5"]);
        let doh = ok(&["2606:4700::1", "1.1.1.1"]);
        let alt = ok(&["8.8.8.8"]);
        assert_eq!(choose_addr(&system, &doh, &alt, true), Some(ip("1.1.1.1")));
        assert_eq!(
            choose_addr(&system, &doh, &alt, false),
            Some(ip("2606:4700::1"))
        );
        assert_eq!(
            choose_addr(&system, &Resolution::NxDomain, &alt, true),
            Some(ip("8.8.8.8"))
        );
        assert_eq!(
            choose_addr(&system, &Resolution::NxDomain, &Resolution::Skipped, true),
            Some(ip("5.5.5.5"))
        );
        assert_eq!(
            choose_addr(
                &ok(&["0.0.0.0"]),
                &Resolution::Skipped,
                &Resolution::Skipped,
                true
            ),
            None
        );
    }

    #[test]
    fn classification_matrix() {
        let dns = report(false, Some("1.2.3.4"));
        let c = |tls: Option<ProbeOutcome>, http: Option<ProbeOutcome>| {
            classify(&dns, tls.as_ref(), http.as_ref(), true)
        };
        assert_eq!(c(Some(good()), None), Blocking::None);
        assert_eq!(c(Some(ProbeOutcome::Reset), None), Blocking::SniReset);
        assert_eq!(c(Some(ProbeOutcome::Timeout), None), Blocking::SniBlackhole);
        assert_eq!(c(Some(ProbeOutcome::Refused), None), Blocking::Ip);
        assert_eq!(
            c(Some(ProbeOutcome::ConnectFailed("t".into())), None),
            Blocking::Ip
        );
        assert_eq!(
            c(Some(ProbeOutcome::CertError("x".into())), None),
            Blocking::Unknown
        );
        assert_eq!(
            c(Some(ProbeOutcome::Alert("x".into())), None),
            Blocking::Unknown
        );
        assert_eq!(
            c(Some(good()), Some(ProbeOutcome::BlockPage("p".into()))),
            Blocking::HttpBlockPage
        );
        assert_eq!(c(Some(good()), Some(ProbeOutcome::Reset)), Blocking::None);
        assert_eq!(
            c(
                Some(ProbeOutcome::CertError("x".into())),
                Some(ProbeOutcome::BlockPage("p".into()))
            ),
            Blocking::HttpBlockPage
        );
        assert_eq!(
            c(
                Some(ProbeOutcome::Reset),
                Some(ProbeOutcome::BlockPage("p".into()))
            ),
            Blocking::SniReset
        );
        assert_eq!(
            c(None, Some(ProbeOutcome::BlockPage("p".into()))),
            Blocking::HttpBlockPage
        );
        assert_eq!(c(None, Some(ProbeOutcome::Reset)), Blocking::SniReset);
        assert_eq!(c(None, Some(good())), Blocking::None);
        assert_eq!(c(None, None), Blocking::None);
    }

    #[test]
    fn classification_dns_and_network() {
        let poisoned = report(true, Some("1.2.3.4"));
        assert_eq!(
            classify(&poisoned, Some(&good()), None, true),
            Blocking::Dns
        );
        assert_eq!(
            classify(&poisoned, Some(&ProbeOutcome::Reset), None, true),
            Blocking::SniReset
        );
        assert_eq!(classify(&poisoned, None, None, true), Blocking::Dns);
        assert_eq!(
            classify(&report(true, None), None, None, true),
            Blocking::Dns
        );
        assert_eq!(
            classify(&report(false, None), None, None, false),
            Blocking::Unknown
        );
        // Connect failure without any working resolver: probably offline.
        let clean = report(false, Some("1.2.3.4"));
        assert_eq!(
            classify(
                &clean,
                Some(&ProbeOutcome::ConnectFailed("t".into())),
                None,
                false
            ),
            Blocking::Unknown
        );
    }

    fn advice_for(
        dns: &DnsReport,
        poison: Option<&PoisonReason>,
        tls: Option<&ProbeResult>,
        http: Option<&ProbeResult>,
    ) -> (Blocking, Vec<String>) {
        let blocking = classify(dns, tls.map(|p| &p.outcome), http.map(|p| &p.outcome), true);
        let lines = advise(&AdviceInput {
            domain: "discord.com",
            dns,
            poison,
            tls,
            http,
            blocking,
            network_ok: true,
        });
        (blocking, lines)
    }

    #[test]
    fn advice_reachable() {
        let dns = report(false, Some("1.2.3.4"));
        let tls = probe("1.2.3.4", good());
        let (b, lines) = advice_for(&dns, None, Some(&tls), None);
        assert_eq!(b, Blocking::None);
        assert_eq!(
            lines,
            vec!["discord.com is reachable without bypass (TLSv1.3 h2, 42 ms).".to_string()]
        );
    }

    #[test]
    fn advice_dns_poisoned() {
        let mut dns = report(true, Some("1.2.3.4"));
        dns.system = Resolution::NxDomain;
        let tls = probe("1.2.3.4", good());
        let (b, lines) = advice_for(&dns, Some(&PoisonReason::NxDomain), Some(&tls), None);
        assert_eq!(b, Blocking::Dns);
        assert!(
            lines[0].starts_with("DNS is poisoned (the system resolver answers NXDOMAIN"),
            "{lines:?}"
        );
        assert!(lines[0].contains("[dns] mode = \"redirect\""));
        assert!(lines[0].contains("DoH"));
        assert!(lines.iter().any(|l| l.contains("fixing DNS alone")));
    }

    #[test]
    fn advice_sni_reset_and_blackhole() {
        let dns = report(false, Some("1.2.3.4"));
        let (b, lines) = advice_for(
            &dns,
            None,
            Some(&probe("1.2.3.4", ProbeOutcome::Reset)),
            None,
        );
        assert_eq!(b, Blocking::SniReset);
        assert_eq!(
            lines,
            vec![
                "TLS is reset after ClientHello: SNI-based DPI, run `fastdpi auto discord.com`."
                    .to_string()
            ]
        );

        let (b, lines) = advice_for(
            &dns,
            None,
            Some(&probe("1.2.3.4", ProbeOutcome::Timeout)),
            None,
        );
        assert_eq!(b, Blocking::SniBlackhole);
        assert!(
            lines[0].contains("silently dropped")
                && lines[0].contains("`fastdpi auto discord.com`")
        );

        let (b, lines) = advice_for(
            &dns,
            None,
            None,
            Some(&probe("1.2.3.4", ProbeOutcome::Reset)),
        );
        assert_eq!(b, Blocking::SniReset);
        assert!(lines[0].contains("--protocol http"), "{lines:?}");
    }

    #[test]
    fn advice_ip_block_and_block_page() {
        let dns = report(false, Some("1.2.3.4"));
        let (b, lines) = advice_for(
            &dns,
            None,
            Some(&probe(
                "1.2.3.4",
                ProbeOutcome::ConnectFailed("connect timed out".into()),
            )),
            None,
        );
        assert_eq!(b, Blocking::Ip);
        assert!(
            lines[0].contains("1.2.3.4:443")
                && lines[0].contains("connect timed out")
                && lines[0].contains("VPN")
        );

        let page = probe(
            "1.2.3.4",
            ProbeOutcome::BlockPage("HTTP 302 redirect to http://195.175.254.2/".into()),
        );
        let (b, lines) = advice_for(&dns, None, Some(&probe("1.2.3.4", good())), Some(&page));
        assert_eq!(b, Blocking::HttpBlockPage);
        assert!(lines[0].contains("195.175.254.2") && lines[0].contains("--protocol http"));
        assert!(lines[1].contains("HTTPS works"));
    }

    #[test]
    fn advice_unknown_variants() {
        let dns = report(false, Some("1.2.3.4"));
        let (b, lines) = advice_for(
            &dns,
            None,
            Some(&probe(
                "1.2.3.4",
                ProbeOutcome::CertError("UnknownIssuer".into()),
            )),
            None,
        );
        assert_eq!(b, Blocking::Unknown);
        assert!(lines[0].contains("MITM"));
        let (_, lines) = advice_for(
            &dns,
            None,
            Some(&probe(
                "1.2.3.4",
                ProbeOutcome::Alert("HandshakeFailure".into()),
            )),
            None,
        );
        assert!(lines[0].contains("HandshakeFailure"));

        let offline = DnsReport {
            system: Resolution::Failed("timeout".into()),
            doh: Resolution::Failed("timeout".into()),
            alt: Resolution::Failed("timeout".into()),
            poisoned: false,
            chosen: None,
        };
        let lines = advise(&AdviceInput {
            domain: "x.com",
            dns: &offline,
            poison: None,
            tls: None,
            http: None,
            blocking: classify(&offline, None, None, false),
            network_ok: false,
        });
        assert!(lines.iter().any(|l| l.contains("DNS-over-HTTPS")));
        assert!(
            lines.iter().any(|l| l.contains("check your network")),
            "{lines:?}"
        );
    }

    #[test]
    fn advice_nxdomain_everywhere() {
        let dns = DnsReport {
            system: Resolution::NxDomain,
            doh: Resolution::NxDomain,
            alt: Resolution::NxDomain,
            poisoned: false,
            chosen: None,
        };
        let lines = advise(&AdviceInput {
            domain: "nope.invalid",
            dns: &dns,
            poison: None,
            tls: None,
            http: None,
            blocking: Blocking::Unknown,
            network_ok: true,
        });
        assert_eq!(
            lines,
            vec!["nope.invalid does not exist (NXDOMAIN): check the spelling.".to_string()]
        );
    }

    #[test]
    fn advice_http_interference_while_https_works() {
        let dns = report(false, Some("1.2.3.4"));
        let (b, lines) = advice_for(
            &dns,
            None,
            Some(&probe("1.2.3.4", good())),
            Some(&probe("1.2.3.4", ProbeOutcome::Reset)),
        );
        assert_eq!(b, Blocking::None);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("Plain HTTP fails (connection reset)"));
    }

    #[test]
    fn advice_untrusted_address_warning() {
        let dns = DnsReport {
            system: ok(&["5.5.5.5"]),
            doh: Resolution::Failed("blocked".into()),
            alt: Resolution::Skipped,
            poisoned: false,
            chosen: Some(IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5))),
        };
        let tls = probe("5.5.5.5", good());
        let (_, lines) = advice_for(&dns, None, Some(&tls), None);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("No trusted resolver answered"))
        );
    }

    #[test]
    fn poison_reason_display() {
        assert!(
            PoisonReason::Sinkhole(ip("0.0.0.0"))
                .to_string()
                .contains("0.0.0.0")
        );
        let m = PoisonReason::Mismatch {
            system: ip("1.1.1.1"),
            trusted: ip("2.2.2.2"),
        }
        .to_string();
        assert!(m.contains("1.1.1.1") && m.contains("2.2.2.2"));
    }
}

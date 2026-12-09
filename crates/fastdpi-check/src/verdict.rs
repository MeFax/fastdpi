//! Pure classification logic: no I/O, so every rule is unit-tested.

use crate::{Blocking, DnsReport, ProbeOutcome, ProbeResult, Resolution};
use std::net::{IpAddr, Ipv4Addr};

/// Addresses no public website resolves to: what hijacking resolvers hand
/// out to make a name unreachable (0.0.0.0, 127.0.0.1, 10.x, ...).
pub fn is_bogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_bogon_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_bogon_v4(v4);
            }
            let first = v6.segments()[0];
            v6.is_unspecified()
                || v6.is_loopback()
                || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (first & 0xffc0) == 0xfe80 // link local fe80::/10
        }
    }
}

fn is_bogon_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT 100.64/10
        || a >= 240
}

/// Picks the address probes use: trusted resolvers first (DoH, then the
/// alternative resolver), the system resolver last; IPv4 first when asked.
pub fn choose_address(dns: &DnsReport, prefer_ipv4: bool) -> Option<IpAddr> {
    for resolution in [&dns.doh, &dns.alt, &dns.system] {
        let usable: Vec<IpAddr> = resolution.addrs().iter().copied().filter(|ip| !is_bogon(*ip)).collect();
        let pick = if prefer_ipv4 { usable.iter().find(|ip| ip.is_ipv4()).or(usable.first()) } else { usable.first() };
        if let Some(ip) = pick {
            return Some(*ip);
        }
    }
    None
}

/// DNS poisoning that is visible without any probe: the system resolver
/// returns nothing useful while a trusted resolver has real addresses.
pub fn obviously_poisoned(dns: &DnsReport) -> bool {
    // Only IPv4 answers count: a machine without IPv6 connectivity
    // legitimately gets "no such host" for a name that has only AAAA records.
    let trusted = dns.doh.addrs().iter().chain(dns.alt.addrs()).any(|ip| ip.is_ipv4() && !is_bogon(*ip));
    if !trusted {
        return false;
    }
    match &dns.system {
        Resolution::NxDomain => true,
        Resolution::Ok(addrs) => addrs.is_empty() || addrs.iter().all(|ip| is_bogon(*ip)),
        Resolution::Failed(_) | Resolution::Skipped => false,
    }
}

/// System and trusted answers share no address. CDNs make this common on
/// its own, so it only means poisoning when probes confirm it.
pub fn disjoint(dns: &DnsReport) -> bool {
    let system = dns.system.addrs();
    let trusted: Vec<IpAddr> = dns.doh.addrs().iter().chain(dns.alt.addrs()).copied().collect();
    !system.is_empty() && !trusted.is_empty() && !system.iter().any(|ip| trusted.contains(ip))
}

/// Combines DNS and probe results into one classification.
///
/// TLS failures are the most specific signal and win. An HTTP failure is
/// judged as an HTTP failure: a reset or silence on port 80 is DPI on plain
/// HTTP, never a TLS verdict, and a refused or failed connect to port 80 is
/// an IP block only when TLS did not already prove the address reachable
/// (a completed handshake to the same address means the site works over
/// HTTPS and only plain HTTP is unavailable).
pub fn classify(dns: &DnsReport, tls: Option<&ProbeResult>, http: Option<&ProbeResult>) -> Blocking {
    if dns.chosen.is_none() {
        return Blocking::Unknown;
    }
    if let Some(tls) = tls
        && let Some(blocking) = tls_failure(&tls.outcome)
    {
        return blocking;
    }
    let tls_ok = tls.is_some_and(|t| t.outcome.is_ok());
    if let Some(http) = http
        && let Some(blocking) = http_failure(&http.outcome, tls_ok)
    {
        return blocking;
    }
    if tls.is_none() && http.is_none() {
        return if dns.poisoned { Blocking::Dns } else { Blocking::Unknown };
    }
    if dns.poisoned { Blocking::Dns } else { Blocking::None }
}

fn tls_failure(outcome: &ProbeOutcome) -> Option<Blocking> {
    match outcome {
        ProbeOutcome::Ok { .. } => None,
        ProbeOutcome::Reset => Some(Blocking::SniReset),
        ProbeOutcome::Timeout => Some(Blocking::SniBlackhole),
        ProbeOutcome::Refused | ProbeOutcome::ConnectFailed(_) => Some(Blocking::Ip),
        ProbeOutcome::BlockPage(_) => Some(Blocking::HttpBlockPage),
        ProbeOutcome::Alert(_) | ProbeOutcome::CertError(_) | ProbeOutcome::Other(_) => Some(Blocking::Unknown),
    }
}

/// `tls_ok`: a TLS handshake to the same address completed, which proves
/// the address reachable whatever happens on port 80.
fn http_failure(outcome: &ProbeOutcome, tls_ok: bool) -> Option<Blocking> {
    match outcome {
        ProbeOutcome::Ok { .. } => None,
        ProbeOutcome::Reset => Some(Blocking::HttpReset),
        ProbeOutcome::Timeout => Some(Blocking::HttpBlackhole),
        ProbeOutcome::Refused | ProbeOutcome::ConnectFailed(_) => {
            Some(if tls_ok { Blocking::HttpsOnly } else { Blocking::Ip })
        }
        ProbeOutcome::BlockPage(_) => Some(Blocking::HttpBlockPage),
        ProbeOutcome::Alert(_) | ProbeOutcome::CertError(_) | ProbeOutcome::Other(_) => Some(Blocking::Unknown),
    }
}

/// Human advice for a report (English, one idea per line).
pub fn advice(domain: &str, blocking: Blocking, dns: &DnsReport) -> Vec<String> {
    let mut lines = Vec::new();
    match blocking {
        Blocking::None => lines.push(format!("{domain} is reachable; no blocking detected.")),
        Blocking::Dns => lines.push(
            "The system DNS answer is tampered with, but the site works with the real address. \
             Use a profile with [dns] mode = \"redirect\" (for example `turkey`)."
                .into(),
        ),
        Blocking::SniReset => lines.push(format!(
            "DPI resets TLS connections that name {domain}. fastdpi can bypass this: \
             run `fastdpi auto {domain}` to find a working strategy."
        )),
        Blocking::SniBlackhole => lines.push(format!(
            "DPI silently drops TLS connections that name {domain}. Strategies with fake packets \
             usually help: run `fastdpi auto {domain}`."
        )),
        Blocking::Ip => lines.push(
            "The server's address itself is unreachable (IP blocking or an outage). \
             fastdpi cannot help with this; a VPN or proxy is needed."
                .into(),
        ),
        Blocking::HttpBlockPage => lines.push(
            "Plain HTTP requests are redirected to a block page. Enable the http rule; \
             host tampering (hostcase, hostspace) or a split at host+1 usually works."
                .into(),
        ),
        Blocking::HttpReset => lines.push(
            "DPI resets plain HTTP requests to this site (HTTPS works). Enable the http rule; \
             host tampering (hostcase, hostspace) or a split at host+1 usually works: \
             `fastdpi auto --protocol http`."
                .into(),
        ),
        Blocking::HttpBlackhole => lines.push(
            "DPI silently drops plain HTTP requests to this site (HTTPS works). Enable the http rule; \
             `fastdpi auto --protocol http` finds a working strategy."
                .into(),
        ),
        Blocking::HttpsOnly => lines.push(format!(
            "{domain} works over HTTPS, but port 80 does not accept connections from here \
             (no plain-HTTP server, or port 80 filtered). The address is not blocked: use https://."
        )),
        Blocking::Unknown => lines.push(
            "Could not determine the kind of blocking. Check the network connection and try again \
             with a longer --timeout."
                .into(),
        ),
    }
    if dns.poisoned && blocking != Blocking::Dns {
        lines.push("The system DNS resolver is also tampered with; enable DNS redirect as well.".into());
    }
    if dns.chosen.is_none() && matches!(dns.doh, Resolution::NxDomain) {
        lines.push(format!("{domain} does not exist according to DNS-over-HTTPS; check the spelling."));
    }
    lines
}

/// Text markers of the block pages served by common national filters.
const BLOCK_PAGE_MARKERS: &[&str] = &[
    // Turkey (BTK, law 5651)
    "5651 sayılı",
    "Bilgi Teknolojileri ve İletişim Kurumu",
    "Bu internet sitesi hakkında",
    "Bu web sitesine erişim",
    "erişime engellenmiştir",
    // Russia (Roskomnadzor)
    "Роскомнадзор",
    "eais.rkn.gov.ru",
    "Доступ к информационному ресурсу ограничен",
    // Iran
    "peyvandha.ir",
    "10.10.34.34",
    // Generic wording
    "access to this site has been blocked",
    "access to this website has been blocked",
    "this website has been blocked",
    "has been blocked by court order",
];

/// Returns the marker when `body` looks like a censorship block page.
pub fn block_page_marker(body: &str) -> Option<&'static str> {
    let lower = body.to_lowercase();
    BLOCK_PAGE_MARKERS.iter().copied().find(|m| lower.contains(&m.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn report(system: Resolution, doh: Resolution) -> DnsReport {
        DnsReport { system, doh, alt: Resolution::Skipped, poisoned: false, chosen: None }
    }

    fn probe(outcome: ProbeOutcome) -> ProbeResult {
        ProbeResult { addr: SocketAddr::from(([1, 1, 1, 1], 443)), outcome, elapsed_ms: 1 }
    }

    #[test]
    fn bogons() {
        for b in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_bogon(ip(b)), "{b}");
        }
        for good in ["1.1.1.1", "195.175.254.2", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(!is_bogon(ip(good)), "{good}");
        }
    }

    #[test]
    fn address_choice_prefers_trusted_and_ipv4() {
        let mut dns =
            report(Resolution::Ok(vec![ip("9.9.9.9")]), Resolution::Ok(vec![ip("2606:4700::1"), ip("1.1.1.1")]));
        assert_eq!(choose_address(&dns, true), Some(ip("1.1.1.1")));
        assert_eq!(choose_address(&dns, false), Some(ip("2606:4700::1")));
        dns.doh = Resolution::Failed("x".into());
        assert_eq!(choose_address(&dns, true), Some(ip("9.9.9.9")));
        dns.system = Resolution::Ok(vec![ip("127.0.0.1")]);
        assert_eq!(choose_address(&dns, true), None, "bogons are never probed");
    }

    #[test]
    fn poisoning_rules() {
        let doh = || Resolution::Ok(vec![ip("162.159.137.232")]);
        assert!(obviously_poisoned(&report(Resolution::NxDomain, doh())));
        assert!(obviously_poisoned(&report(Resolution::Ok(vec![ip("0.0.0.0")]), doh())));
        assert!(obviously_poisoned(&report(Resolution::Ok(vec![]), doh())));
        assert!(!obviously_poisoned(&report(Resolution::Ok(vec![ip("162.159.137.232")]), doh())));
        assert!(!obviously_poisoned(&report(Resolution::NxDomain, Resolution::NxDomain)), "both agree");
        assert!(!obviously_poisoned(&report(Resolution::Failed("timeout".into()), doh())));
        let v6_only = || Resolution::Ok(vec![ip("2a02:e00:ffec:4b8::1")]);
        assert!(!obviously_poisoned(&report(Resolution::NxDomain, v6_only())), "IPv6-only name");

        assert!(disjoint(&report(Resolution::Ok(vec![ip("195.175.254.2")]), doh())));
        assert!(!disjoint(&report(Resolution::Ok(vec![ip("162.159.137.232"), ip("1.2.3.4")]), doh())));
        assert!(!disjoint(&report(Resolution::NxDomain, doh())));
    }

    #[test]
    fn classification() {
        let mut dns = report(Resolution::Ok(vec![ip("1.1.1.1")]), Resolution::Ok(vec![ip("1.1.1.1")]));
        dns.chosen = Some(ip("1.1.1.1"));
        let ok = probe(ProbeOutcome::Ok { latency_ms: 20, detail: "TLSv1.3".into() });
        let classify_tls = |dns: &DnsReport, o: ProbeOutcome| classify(dns, Some(&probe(o)), None);
        assert_eq!(classify(&dns, Some(&ok), None), Blocking::None);
        assert_eq!(classify_tls(&dns, ProbeOutcome::Reset), Blocking::SniReset);
        assert_eq!(classify_tls(&dns, ProbeOutcome::Timeout), Blocking::SniBlackhole);
        assert_eq!(classify_tls(&dns, ProbeOutcome::Refused), Blocking::Ip);
        assert_eq!(classify_tls(&dns, ProbeOutcome::ConnectFailed("x".into())), Blocking::Ip);
        assert_eq!(classify_tls(&dns, ProbeOutcome::Alert("x".into())), Blocking::Unknown);
        let no_route = ProbeOutcome::Other("this machine has no route to 2a02::1".into());
        assert_eq!(classify_tls(&dns, no_route), Blocking::Unknown, "not an IP block");
        let page = probe(ProbeOutcome::BlockPage("x".into()));
        let tls_reset = probe(ProbeOutcome::Reset);
        assert_eq!(classify(&dns, Some(&ok), Some(&page)), Blocking::HttpBlockPage);
        assert_eq!(classify(&dns, Some(&tls_reset), Some(&page)), Blocking::SniReset);
        dns.poisoned = true;
        assert_eq!(classify(&dns, Some(&ok), None), Blocking::Dns);
        assert_eq!(classify(&dns, None, None), Blocking::Dns);
        assert!(advice("x.com", Blocking::SniReset, &dns).iter().any(|l| l.contains("DNS")));
        dns.chosen = None;
        assert_eq!(classify(&dns, Some(&ok), None), Blocking::Unknown);
    }

    /// `check --http`: a completed TLS handshake proves the address
    /// reachable, so no plain-HTTP failure may turn into an IP block, and
    /// HTTP resets or silence are HTTP verdicts, not TLS ones.
    #[test]
    fn http_failures_after_working_tls_are_not_ip_blocks() {
        let mut dns = report(Resolution::Ok(vec![ip("1.1.1.1")]), Resolution::Ok(vec![ip("1.1.1.1")]));
        dns.chosen = Some(ip("1.1.1.1"));
        let ok = probe(ProbeOutcome::Ok { latency_ms: 20, detail: "TLSv1.3".into() });
        let with_http =
            |dns: &DnsReport, tls: Option<&ProbeResult>, o: ProbeOutcome| classify(dns, tls, Some(&probe(o)));
        assert_eq!(with_http(&dns, Some(&ok), ProbeOutcome::Refused), Blocking::HttpsOnly);
        assert_eq!(with_http(&dns, Some(&ok), ProbeOutcome::ConnectFailed("timed out".into())), Blocking::HttpsOnly);
        assert_eq!(with_http(&dns, Some(&ok), ProbeOutcome::Reset), Blocking::HttpReset);
        assert_eq!(with_http(&dns, Some(&ok), ProbeOutcome::Timeout), Blocking::HttpBlackhole);
        assert_eq!(with_http(&dns, Some(&ok), ProbeOutcome::Other("not HTTP".into())), Blocking::Unknown);
        let http_ok = ProbeOutcome::Ok { latency_ms: 5, detail: "HTTP 200".into() };
        assert_eq!(with_http(&dns, Some(&ok), http_ok), Blocking::None);
        for blocking in [Blocking::HttpsOnly, Blocking::HttpReset, Blocking::HttpBlackhole] {
            assert_ne!(blocking.label(), Blocking::Ip.label());
        }
        assert!(!Blocking::HttpsOnly.looks_blocked() && !Blocking::HttpsOnly.bypassable());
        assert!(Blocking::HttpReset.looks_blocked() && Blocking::HttpReset.bypassable());

        // Without a working handshake there is no proof the address is up.
        assert_eq!(with_http(&dns, None, ProbeOutcome::Refused), Blocking::Ip);
        assert_eq!(with_http(&dns, None, ProbeOutcome::Reset), Blocking::HttpReset);
        let tls_alert = probe(ProbeOutcome::Alert("x".into()));
        assert_eq!(with_http(&dns, Some(&tls_alert), ProbeOutcome::Refused), Blocking::Unknown, "TLS failure wins");
        let tls_down = probe(ProbeOutcome::ConnectFailed("x".into()));
        assert_eq!(with_http(&dns, Some(&tls_down), ProbeOutcome::Refused), Blocking::Ip);

        // DNS poisoning still adds its advice line to HTTP verdicts.
        dns.poisoned = true;
        assert_eq!(with_http(&dns, Some(&ok), ProbeOutcome::Refused), Blocking::HttpsOnly);
        assert!(advice("x.com", Blocking::HttpsOnly, &dns).iter().any(|l| l.contains("DNS")));
    }

    #[test]
    fn verdict_json_names() {
        let names: Vec<String> = [Blocking::HttpReset, Blocking::HttpBlackhole, Blocking::HttpsOnly, Blocking::Ip]
            .iter()
            .map(|b| serde_json::to_string(b).unwrap())
            .collect();
        assert_eq!(names, ["\"http-reset\"", "\"http-blackhole\"", "\"https-only\"", "\"ip\""]);
    }

    #[test]
    fn advice_mentions_the_domain_and_tune() {
        let dns = report(Resolution::Ok(vec![ip("1.1.1.1")]), Resolution::Skipped);
        let lines = advice("discord.com", Blocking::SniReset, &dns);
        assert!(lines[0].contains("discord.com") && lines[0].contains("fastdpi auto"));
        for b in [
            Blocking::None,
            Blocking::Dns,
            Blocking::SniBlackhole,
            Blocking::Ip,
            Blocking::HttpBlockPage,
            Blocking::HttpReset,
            Blocking::HttpBlackhole,
            Blocking::HttpsOnly,
            Blocking::Unknown,
        ] {
            assert!(!advice("a.b", b, &dns).is_empty());
        }
    }

    #[test]
    fn block_pages_and_urls() {
        assert!(block_page_marker("<html>Bu internet sitesi hakkında 5651 sayılı kanun...</html>").is_some());
        assert!(block_page_marker("ACCESS TO THIS SITE HAS BEEN BLOCKED").is_some());
        assert!(block_page_marker("<html>Welcome to example.com</html>").is_none());
    }
}

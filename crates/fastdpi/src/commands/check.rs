//! `fastdpi check`: diagnose how domains are blocked (no admin needed).

use crate::cli::CheckArgs;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ui::{self, Painter, Tone};
use fastdpi_check::{Blocking, CheckOptions, DomainReport, ProbeOutcome, ProbeResult, Resolution};
use fastdpi_config::Paths;
use fastdpi_hostlist::HostList;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub fn check(ctx: &Ctx, args: CheckArgs) -> anyhow::Result<u8> {
    let mut domains = Vec::new();
    for input in &args.domains {
        let host = fastdpi_hostlist::normalize_host_input(input)
            .ok_or_else(|| Failure::usage(format!("'{input}' is not a domain name or URL")))?;
        push_unique(&mut domains, host);
    }
    if let Some(list) = &args.list {
        for host in list_hosts(&ctx.read_paths(), list)? {
            push_unique(&mut domains, host);
        }
    }
    if domains.is_empty() {
        return Err(Failure::usage("nothing to check")
            .hint("give domains (`fastdpi check discord.com`) or --list NAME")
            .into());
    }
    let opts = CheckOptions {
        timeout: Duration::from_secs(args.timeout.max(1)),
        alt_dns: parse_alt_dns(&args.alt_dns)?,
        tls: true,
        http: args.http,
        ..CheckOptions::default()
    };
    if !ctx.json() && !ui::quiet() {
        let what = if domains.len() == 1 { domains[0].clone() } else { format!("{} domains", domains.len()) };
        eprintln!("{}", ui::err().dim(format!("checking {what}…")));
    }
    let reports = fastdpi_check::check_many(&domains, &opts);
    if ctx.json() {
        ui::print_json(&reports)?;
        return Ok(0);
    }
    let p = ui::out();
    for (i, report) in reports.iter().enumerate() {
        if i > 0 {
            println!();
        }
        print_report(p, report);
    }
    if reports.len() > 1 {
        let blocked = reports.iter().filter(|r| r.blocking.looks_blocked()).count();
        println!();
        println!("{} of {} domains look blocked", blocked, reports.len());
    }
    Ok(0)
}

fn push_unique(domains: &mut Vec<String>, host: String) {
    if !domains.contains(&host) {
        domains.push(host);
    }
}

/// Plain hosts of a built-in list or a list file: `*.x` and `=x` patterns
/// are reduced to `x`.
pub fn list_hosts(paths: &Paths, name: &str) -> anyhow::Result<Vec<String>> {
    let list = super::list::load_list(paths, name)?;
    Ok(plain_hosts(&list))
}

pub fn plain_hosts(list: &HostList) -> Vec<String> {
    let mut hosts: Vec<String> = list
        .patterns()
        .iter()
        .map(|pattern| pattern.trim_start_matches("*.").trim_start_matches('=').to_string())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// `ip:port`, a bare IP (port 53), or `off`.
pub fn parse_alt_dns(text: &str) -> anyhow::Result<Option<SocketAddr>> {
    let text = text.trim();
    if text.is_empty() || ["off", "none", "no"].contains(&text.to_ascii_lowercase().as_str()) {
        return Ok(None);
    }
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(Some(addr));
    }
    if let Ok(ip) = text.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, 53)));
    }
    Err(Failure::usage(format!("invalid --alt-dns '{text}'"))
        .hint("use ip:port (e.g. 77.88.8.8:1253) or \"off\"")
        .into())
}

pub fn blocking_tone(blocking: Blocking) -> Tone {
    match blocking {
        Blocking::None => Tone::Ok,
        Blocking::Unknown | Blocking::HttpsOnly => Tone::Warn,
        _ => Tone::Bad,
    }
}

fn print_report(p: Painter, report: &DomainReport) {
    let tone = blocking_tone(report.blocking);
    println!("{} {}  {}", p.mark(tone), p.bold(&report.domain), p.tone(tone, report.blocking.label()),);
    let row = |label: &str, value: String| println!("    {}  {value}", p.dim(format!("{label:<4}")));

    let dns = &report.dns;
    let mut line = [("system", &dns.system), ("DoH", &dns.doh), ("alt", &dns.alt)]
        .iter()
        .map(|(name, r)| format!("{} {}", p.dim(*name), resolution(p, r)))
        .collect::<Vec<_>>()
        .join(&p.dim(" · "));
    if dns.poisoned {
        line.push_str(&format!("  {}", p.red("poisoned")));
    }
    row("DNS", line);
    if let Some(tls) = &report.tls {
        row("TLS", probe(p, tls));
    }
    if let Some(http) = &report.http {
        row("HTTP", probe(p, http));
    }
    if report.tls.is_none() && report.http.is_none() {
        row("TLS", p.dim("not probed (no usable address)"));
    }
    for advice in &report.advice {
        println!("    {} {advice}", p.cyan("→"));
    }
}

fn resolution(p: Painter, r: &Resolution) -> String {
    match r {
        Resolution::Ok(addrs) if addrs.is_empty() => p.yellow("no addresses"),
        Resolution::Ok(addrs) => {
            let shown: Vec<String> = addrs.iter().take(2).map(IpAddr::to_string).collect();
            let more = addrs.len().saturating_sub(2);
            if more > 0 { format!("{} +{more}", shown.join(", ")) } else { shown.join(", ") }
        }
        Resolution::NxDomain => p.yellow("NXDOMAIN"),
        Resolution::Failed(e) => p.yellow(format!("failed ({e})")),
        Resolution::Skipped => p.dim("skipped"),
    }
}

fn probe(p: Painter, r: &ProbeResult) -> String {
    let addr = p.dim(format!("({}, {} ms)", r.addr, r.elapsed_ms));
    let outcome = match &r.outcome {
        ProbeOutcome::Ok { latency_ms, detail } => {
            return format!("{} {} {}", p.green("ok"), detail, p.dim(format!("({}, {latency_ms} ms)", r.addr)));
        }
        ProbeOutcome::Reset => "connection reset".to_string(),
        ProbeOutcome::Timeout => "timed out".to_string(),
        ProbeOutcome::Refused => "connection refused".to_string(),
        ProbeOutcome::ConnectFailed(e) => format!("connect failed: {e}"),
        ProbeOutcome::Alert(a) => format!("TLS alert: {a}"),
        ProbeOutcome::CertError(e) => format!("certificate error: {e}"),
        ProbeOutcome::BlockPage(url) => format!("block page: {url}"),
        ProbeOutcome::Other(e) => e.clone(),
    };
    format!("{} {addr}", p.red(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt_dns_parsing() {
        assert_eq!(parse_alt_dns("off").unwrap(), None);
        assert_eq!(parse_alt_dns("OFF").unwrap(), None);
        assert_eq!(parse_alt_dns("77.88.8.8:1253").unwrap(), Some("77.88.8.8:1253".parse().unwrap()));
        assert_eq!(parse_alt_dns("1.1.1.1").unwrap(), Some("1.1.1.1:53".parse().unwrap()));
        assert_eq!(parse_alt_dns("[::1]:5353").unwrap(), Some("[::1]:5353".parse().unwrap()));
        let err = parse_alt_dns("nonsense").unwrap_err();
        assert_eq!(crate::error::report(&err).code, crate::error::EXIT_USAGE);
    }

    #[test]
    fn list_patterns_become_plain_hosts() {
        let list: HostList =
            ["discord.com", "*.discordapp.net", "=gateway.discord.gg", "discordapp.net"].into_iter().collect();
        let hosts = plain_hosts(&list);
        assert_eq!(hosts, ["discord.com", "discordapp.net", "gateway.discord.gg"]);
    }

    #[test]
    fn builtin_lists_resolve() {
        let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-no-such-home"));
        let hosts = list_hosts(&paths, "discord").unwrap();
        assert!(hosts.iter().any(|h| h == "discord.com"));
        assert!(hosts.iter().all(|h| !h.starts_with("*.") && !h.starts_with('=')));
        assert!(list_hosts(&paths, "no-such-list").is_err());
    }
}

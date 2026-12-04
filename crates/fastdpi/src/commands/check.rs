//! `fastdpi check`: how is a domain blocked (DNS, TLS, HTTP)?

use crate::cli::CheckArgs;
use crate::client;
use crate::ctx::Ctx;
use crate::error::usage;
use crate::progress::Spinner;
use crate::ui::{self, Glyph, TableBuilder, Tone};
use anyhow::Context as _;
use fastdpi_check::{Blocking, CheckOptions, DomainReport, ProbeOutcome, ProbeResult, Resolution};
use fastdpi_engine::EngineState;
use fastdpi_hostlist::HostList;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

/// Most domains a single `check` run accepts (lists can be large).
const MAX_DOMAINS: usize = 500;

/// Parses `--alt-dns`: `ip:port`, a bare IP (port 53) or `off`.
pub fn parse_alt_dns(text: &str) -> anyhow::Result<Option<SocketAddr>> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("off") || text.eq_ignore_ascii_case("none") || text.is_empty() {
        return Ok(None);
    }
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(Some(addr));
    }
    if let Ok(ip) = text.parse::<std::net::IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, 53)));
    }
    Err(usage(
        format!("invalid --alt-dns '{text}'"),
        "use ip:port (e.g. 77.88.8.8:1253, [2a02:6b8::feed:0ff]:1253) or `off`",
    ))
}

/// Turns list patterns into concrete domains to probe (`*.x` and `=x`
/// become `x`), deduplicated, in list order.
pub fn patterns_to_domains(patterns: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(patterns.len());
    for p in patterns {
        let d = p
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('=')
            .trim_start_matches('.');
        if !d.is_empty() && !out.iter().any(|x| x == d) {
            out.push(d.to_owned());
        }
    }
    out
}

/// Loads `--list`: a built-in name, a file path, or a list in `<root>/lists`.
pub fn load_list(ctx: &Ctx, name: &str) -> anyhow::Result<HostList> {
    let mut list = HostList::new();
    if fastdpi_hostlist::builtin::get(name).is_some() {
        list.load_builtin(name)?;
        return Ok(list);
    }
    let direct = Path::new(name);
    let path = if direct.is_file() {
        direct.to_path_buf()
    } else {
        ctx.paths.resolve_list(name)
    };
    if !path.is_file() {
        crate::bail_hint!(
            "see the available lists with `fastdpi list show`",
            "no built-in list or list file named '{name}'"
        );
    }
    list.load_file(&path)
        .with_context(|| format!("cannot read list {}", path.display()))?;
    Ok(list)
}

fn collect_domains(ctx: &Ctx, args: &CheckArgs) -> anyhow::Result<Vec<String>> {
    let mut domains: Vec<String> = Vec::new();
    for input in &args.domains {
        match fastdpi_hostlist::normalize_host_input(input) {
            Some(host) => {
                if !domains.contains(&host) {
                    domains.push(host);
                }
            }
            None => {
                return Err(usage(
                    format!("'{input}' is not a domain name or URL"),
                    "example: `fastdpi check discord.com https://youtube.com/watch`",
                ));
            }
        }
    }
    if let Some(name) = &args.list {
        let list = load_list(ctx, name)?;
        for d in patterns_to_domains(&list.patterns()) {
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
    }
    if domains.is_empty() {
        return Err(usage(
            "no domains given",
            "example: `fastdpi check discord.com youtube.com`, or `fastdpi check --list discord`",
        ));
    }
    if domains.len() > MAX_DOMAINS {
        ui::warning(format!(
            "checking only the first {MAX_DOMAINS} of {} domains",
            domains.len()
        ));
        domains.truncate(MAX_DOMAINS);
    }
    Ok(domains)
}

pub fn run(ctx: &Ctx, args: &CheckArgs) -> anyhow::Result<()> {
    let domains = collect_domains(ctx, args)?;
    let opts = CheckOptions {
        timeout: Duration::from_secs(args.timeout.clamp(1, 60)),
        alt_dns: parse_alt_dns(&args.alt_dns)?,
        tls: true,
        http: args.http,
        ..CheckOptions::default()
    };
    // Results include fastdpi's own effect while it is on.
    let bypass_active =
        client::try_status().is_some_and(|(_, s)| matches!(s.state, EngineState::Running));

    let spinner = Spinner::start(format!(
        "Checking {}{}",
        ui::plural(domains.len(), "domain", "domains"),
        ui::ellipsis()
    ));
    let reports = fastdpi_check::check_many(&domains, &opts);
    spinner.finish();

    if ctx.json() {
        let json = serde_json::json!({
            "bypass_active": bypass_active,
            "reports": reports,
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    print_reports(&reports, args.http, bypass_active);
    Ok(())
}

fn dns_cell(report: &DomainReport) -> (String, Tone) {
    let dns = &report.dns;
    let (glyph, tone, text) = if dns.poisoned {
        (Glyph::Fail, Tone::Bad, "poisoned".to_owned())
    } else {
        match &dns.system {
            Resolution::Ok(_) => (Glyph::Ok, Tone::Ok, "ok".to_owned()),
            Resolution::Skipped => (Glyph::Ok, Tone::Dim, "ip literal".to_owned()),
            Resolution::NxDomain if dns.chosen.is_none() => {
                (Glyph::Fail, Tone::Bad, "no such domain".to_owned())
            }
            Resolution::NxDomain | Resolution::Failed(_) if dns.chosen.is_some() => {
                (Glyph::Warn, Tone::Warn, "system failed".to_owned())
            }
            _ => (Glyph::Fail, Tone::Bad, "no answer".to_owned()),
        }
    };
    (format!("{} {text}", ui::g(glyph)), tone)
}

/// Short label of a probe outcome.
pub fn outcome_label(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::Ok { latency_ms, .. } => format!("{latency_ms} ms"),
        ProbeOutcome::Reset => "reset".into(),
        ProbeOutcome::Timeout => "timeout".into(),
        ProbeOutcome::Refused => "refused".into(),
        ProbeOutcome::ConnectFailed(_) => "no connection".into(),
        ProbeOutcome::Alert(a) => format!("alert {}", ui::truncate(a, 18)),
        ProbeOutcome::CertError(_) => "bad certificate".into(),
        ProbeOutcome::BlockPage(_) => "block page".into(),
        ProbeOutcome::Other(o) => ui::truncate(o, 20),
    }
}

fn probe_cell(probe: Option<&ProbeResult>) -> (String, Tone) {
    match probe {
        None => ("-".into(), Tone::Dim),
        Some(p) if p.outcome.is_ok() => (
            format!("{} {}", ui::g(Glyph::Ok), outcome_label(&p.outcome)),
            Tone::Ok,
        ),
        Some(p) => (
            format!("{} {}", ui::g(Glyph::Fail), outcome_label(&p.outcome)),
            Tone::Bad,
        ),
    }
}

fn verdict_cell(blocking: Blocking) -> (String, Tone) {
    match blocking {
        Blocking::None => (
            format!("{} {}", ui::g(Glyph::Ok), blocking.label()),
            Tone::Ok,
        ),
        Blocking::Unknown => (format!("? {}", blocking.label()), Tone::Dim),
        Blocking::Ip => (
            format!("{} {}", ui::g(Glyph::Fail), blocking.label()),
            Tone::Bad,
        ),
        _ => (
            format!("{} {}", ui::g(Glyph::Fail), blocking.label()),
            Tone::Warn,
        ),
    }
}

fn print_reports(reports: &[DomainReport], http: bool, bypass_active: bool) {
    let mut headers = vec!["domain", "dns", "tls"];
    if http {
        headers.push("http");
    }
    headers.push("verdict");
    let mut table = TableBuilder::new(&headers);
    for r in reports {
        let mut cells = vec![table.cell(&r.domain, Tone::Bold)];
        let (text, tone) = dns_cell(r);
        cells.push(table.cell(text, tone));
        let (text, tone) = probe_cell(r.tls.as_ref());
        cells.push(table.cell(text, tone));
        if http {
            let (text, tone) = probe_cell(r.http.as_ref());
            cells.push(table.cell(text, tone));
        }
        let (text, tone) = verdict_cell(r.blocking);
        cells.push(table.cell(text, tone));
        table.row(cells);
    }
    println!();
    table.print();

    // Advice for every domain that is not simply reachable.
    let troubled: Vec<&DomainReport> = reports
        .iter()
        .filter(|r| r.blocking != Blocking::None)
        .collect();
    for r in &troubled {
        println!();
        println!(
            "{} {}",
            ui::bold(&r.domain),
            ui::paint(
                format!("{} {}", ui::g(Glyph::Sep), r.blocking.label()),
                Tone::Dim
            )
        );
        for line in &r.advice {
            println!(
                "  {} {}",
                ui::dim(ui::g(Glyph::Bullet)),
                ui::render_code(line)
            );
        }
    }

    println!();
    let blocked: Vec<&DomainReport> = reports
        .iter()
        .filter(|r| r.blocking != Blocking::None && r.blocking != Blocking::Unknown)
        .collect();
    let bypassable: Vec<String> = blocked
        .iter()
        .filter(|r| r.blocking.bypassable())
        .map(|r| r.domain.clone())
        .collect();
    let unknown = reports
        .iter()
        .filter(|r| r.blocking == Blocking::Unknown)
        .count();
    if blocked.is_empty() && unknown == 0 {
        println!(
            "{} {} reachable",
            ui::mark(Glyph::Ok),
            if reports.len() == 1 {
                "the domain is".to_owned()
            } else {
                format!("all {} domains are", reports.len())
            }
        );
    } else if blocked.is_empty() {
        println!(
            "{} {} could not be checked {} is the network up?",
            ui::mark(Glyph::Warn),
            ui::plural(unknown, "domain", "domains"),
            ui::g(Glyph::Sep)
        );
    } else {
        let mut line = format!(
            "{} {} of {} blocked",
            ui::mark(Glyph::Fail),
            blocked.len(),
            reports.len()
        );
        if !bypassable.is_empty() {
            let shown: Vec<String> = bypassable.iter().take(3).cloned().collect();
            line.push_str(&format!(
                " {} try: {}",
                ui::g(Glyph::Sep),
                ui::code(format!("fastdpi auto {}", shown.join(" ")))
            ));
        } else {
            line.push_str(&format!(
                " {} {}",
                ui::g(Glyph::Sep),
                ui::dim("an IP-level block cannot be bypassed by DPI tricks; a VPN is needed")
            ));
        }
        println!("{line}");
    }
    if bypass_active {
        println!(
            "{}",
            ui::dim(
                "note: fastdpi is on, so these results include its effect (`fastdpi off` to measure the raw network)"
            )
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt_dns_forms() {
        assert_eq!(parse_alt_dns("off").unwrap(), None);
        assert_eq!(parse_alt_dns(" OFF ").unwrap(), None);
        assert_eq!(
            parse_alt_dns("77.88.8.8:1253").unwrap(),
            Some("77.88.8.8:1253".parse().unwrap())
        );
        assert_eq!(
            parse_alt_dns("1.1.1.1").unwrap(),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_alt_dns("[2a02:6b8::feed:0ff]:1253").unwrap(),
            Some("[2a02:6b8::feed:0ff]:1253".parse().unwrap())
        );
        let err = parse_alt_dns("dns.example").unwrap_err();
        assert_eq!(crate::error::Report::from_error(&err).code, 2);
    }

    #[test]
    fn list_patterns_become_domains() {
        let patterns: Vec<String> = [
            "discord.com",
            "*.discord.gg",
            "=discord.media",
            "discord.gg",
            ".x.org",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            patterns_to_domains(&patterns),
            ["discord.com", "discord.gg", "discord.media", "x.org"]
        );
    }

    #[test]
    fn outcome_labels() {
        assert_eq!(
            outcome_label(&ProbeOutcome::Ok {
                latency_ms: 84,
                detail: "TLSv1.3".into()
            }),
            "84 ms"
        );
        assert_eq!(outcome_label(&ProbeOutcome::Reset), "reset");
        assert_eq!(
            outcome_label(&ProbeOutcome::ConnectFailed("x".into())),
            "no connection"
        );
        assert_eq!(
            outcome_label(&ProbeOutcome::BlockPage("rkn".into())),
            "block page"
        );
    }

    #[test]
    fn verdict_cells() {
        assert_eq!(verdict_cell(Blocking::None).1, Tone::Ok);
        assert_eq!(verdict_cell(Blocking::Ip).1, Tone::Bad);
        assert_eq!(verdict_cell(Blocking::SniReset).1, Tone::Warn);
        assert!(
            verdict_cell(Blocking::SniReset)
                .0
                .contains("DPI: TLS reset")
        );
    }
}

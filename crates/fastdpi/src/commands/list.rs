//! `fastdpi list show|cat|match`: host lists.

use crate::cli::ListCommand;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ipc::{Request, Response};
use crate::ui::{self, Tone};
use anyhow::Context as _;
use fastdpi_config::{HostRule, IpRange, Paths, QuicAction};
use fastdpi_hostlist::{HostList, builtin};
use fastdpi_policy::LearnedStore;
use serde::Serialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub fn dispatch(ctx: &Ctx, command: ListCommand) -> anyhow::Result<u8> {
    match command {
        ListCommand::Show => show(ctx),
        ListCommand::Cat { name } => cat(ctx, &name),
        ListCommand::Match { host, ip, profile } => matches(ctx, &host, ip.as_deref(), profile.as_deref()),
    }
}

/// Loads a built-in list or a list file: a name in the lists folder (as
/// profiles reference them), else a path. Lines that hold no valid pattern
/// are skipped, as the engine skips them, with a warning that quotes them.
///
/// Files are found and read through `paths` ([`Ctx::read_paths`]: with
/// administrator rights, never through a link).
pub fn load_list(paths: &Paths, name: &str) -> anyhow::Result<HostList> {
    let mut list = HostList::new();
    if builtin::get(name).is_some() {
        list.load_builtin(name)?;
        return Ok(list);
    }
    let path = locate_file(paths, name).ok_or_else(|| {
        Failure::new(format!("host list '{name}' not found")).hint("see the available lists with `fastdpi list show`")
    })?;
    if let Some(summary) = load_list_file(paths, &mut list, &path)?.rejected_summary() {
        ui::warning(format!("host list '{name}': {summary}"));
    }
    Ok(list)
}

/// Adds the list file `path` to `list`, read through `paths`.
fn load_list_file(
    paths: &Paths,
    list: &mut HostList,
    path: &Path,
) -> Result<fastdpi_hostlist::LoadStats, fastdpi_hostlist::HostListError> {
    let bytes = paths
        .read_list(path)
        .map_err(|source| fastdpi_hostlist::HostListError::Io { path: path.display().to_string(), source })?;
    Ok(list.load_bytes(&bytes))
}

fn locate_file(paths: &Paths, name: &str) -> Option<PathBuf> {
    let in_lists = paths.resolve_list(name);
    if paths.file_exists(&in_lists) {
        return Some(in_lists);
    }
    let given = Path::new(name);
    paths.file_exists(given).then(|| given.to_path_buf())
}

/// `*.txt` files of the lists folder, sorted by name.
fn user_lists(paths: &Paths) -> Vec<PathBuf> {
    paths.list_files(&paths.lists_dir(), "txt")
}

#[derive(Serialize)]
struct ListInfo {
    name: String,
    source: &'static str,
    description: String,
    patterns: usize,
    /// Lines that hold no valid pattern; the engine skips them.
    rejected: usize,
    /// The first few of them, as `line N: what is wrong`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rejected_lines: Vec<String>,
    path: Option<PathBuf>,
}

fn show(ctx: &Ctx) -> anyhow::Result<u8> {
    let mut lists = Vec::new();
    for list in builtin::all() {
        let mut hosts = HostList::new();
        hosts.extend_from_str(list.content);
        lists.push(ListInfo {
            name: list.name.to_string(),
            source: "built-in",
            description: list.description.to_string(),
            patterns: hosts.len(),
            rejected: 0,
            rejected_lines: Vec::new(),
            path: None,
        });
    }
    let paths = ctx.read_paths();
    for path in user_lists(&paths) {
        let mut hosts = HostList::new();
        let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let (description, stats) = match load_list_file(&paths, &mut hosts, &path) {
            Ok(stats) if stats.rejected > 0 => {
                let lines = if stats.rejected == 1 { "line" } else { "lines" };
                (format!("{} invalid {lines} skipped; `fastdpi list cat {name}` shows them", stats.rejected), stats)
            }
            Ok(stats) => (String::new(), stats),
            Err(e) => (format!("error: {e}"), Default::default()),
        };
        lists.push(ListInfo {
            name,
            source: "user",
            description,
            patterns: hosts.len(),
            rejected: stats.rejected,
            rejected_lines: stats.rejected_lines.iter().map(ToString::to_string).collect(),
            path: Some(path),
        });
    }
    if ctx.json() {
        ui::print_json(&lists)?;
        return Ok(0);
    }
    let mut table = ui::table(["List", "Source", "Patterns", "Description"]);
    for list in &lists {
        let source_tone = if list.source == "user" { Tone::Info } else { Tone::Dim };
        let description_tone = if list.description.starts_with("error:") {
            Tone::Bad
        } else if list.rejected > 0 {
            Tone::Warn
        } else {
            Tone::Plain
        };
        table.add_row(vec![
            ui::cell(&list.name, Tone::Plain),
            ui::cell(list.source, source_tone),
            ui::cell(list.patterns, Tone::Plain),
            ui::cell(&list.description, description_tone),
        ]);
    }
    println!("{table}");
    ui::tip(format!(
        "user lists live in {}; reference them in a profile as `lists = [\"name\"]`",
        ctx.paths.lists_dir().display()
    ));
    Ok(0)
}

fn cat(ctx: &Ctx, name: &str) -> anyhow::Result<u8> {
    let list = load_list(&ctx.read_paths(), name)?;
    let patterns = list.patterns();
    if ctx.json() {
        ui::print_json(&patterns)?;
    } else {
        let mut out = String::with_capacity(patterns.len() * 16);
        for pattern in &patterns {
            out.push_str(pattern);
            out.push('\n');
        }
        print!("{out}");
    }
    Ok(0)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ListMatch {
    /// `list <name>`, `domains`, `ips` or `ip-list <name>`.
    pub source: String,
    /// The pattern or address range that matched.
    pub pattern: Option<String>,
    pub error: Option<String>,
}

/// The `[[rules]]` entry a connection falls under.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuleMatch {
    /// Position in the profile's `rules`.
    pub index: usize,
    /// The rule's name, or `rules[N]`.
    pub rule: String,
    /// `name` (lists, domains) or `address` (ips, ip-lists).
    pub by: &'static str,
    /// What in the rule matched.
    pub matched: ListMatch,
}

/// A strategy chain as the connection would get it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChainInfo {
    /// The rule it comes from; None for the profile-level section.
    pub rule: Option<String>,
    /// False when the protocol is off in the profile.
    pub enabled: bool,
    /// `[strategy, fallback...]` (TLS, HTTP), or the QUIC action and,
    /// for `desync`, its strategy.
    pub chain: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct MatchReport {
    /// The host name; None when an address alone was given.
    pub host: Option<String>,
    /// The destination address, when given.
    pub ip: Option<IpAddr>,
    pub profile: String,
    pub all: bool,
    pub auto_listed: bool,
    /// `targets.lists` and `targets.domains` against the name,
    /// `targets.ips` and `targets.ip-lists` against the address.
    pub matches: Vec<ListMatch>,
    pub excluded_by: Option<String>,
    /// The rule that decides, as the engine picks it: by name first, then
    /// by address.
    pub rule: Option<RuleMatch>,
    /// Rule lists that could not be read (the engine would not start).
    pub rule_errors: Vec<ListMatch>,
    pub targeted: bool,
    /// The chains a targeted connection uses; None when it is not targeted.
    pub tls: Option<ChainInfo>,
    pub http: Option<ChainInfo>,
    pub quic: Option<ChainInfo>,
    /// The key auto mode learns the host under (`host#rule` under a rule).
    pub learning_key: Option<String>,
}

/// Which lists, address targets and rules of `profile` target `host` (or
/// the connection to `ip` without a name), and with which chains.
pub fn match_report(
    paths: &Paths,
    profile: &fastdpi_config::Profile,
    host: Option<&str>,
    ip: Option<IpAddr>,
    auto_listed: bool,
) -> MatchReport {
    let targets = &profile.targets;
    let mut matches = Vec::new();
    if let Some(host) = host {
        for name in &targets.lists {
            let (pattern, error) = match load_profile_list(paths, name) {
                Ok(list) => (list.matching_rule(host), None),
                Err(e) => (None, Some(e)),
            };
            matches.push(ListMatch { source: format!("list {name}"), pattern, error });
        }
        if !targets.domains.is_empty() {
            let inline: HostList = targets.domains.iter().map(String::as_str).collect();
            matches.push(ListMatch { source: "domains".into(), pattern: inline.matching_rule(host), error: None });
        }
    }
    if let Some(ip) = ip {
        matches.extend(address_matches(paths, &targets.ips, &targets.ip_lists, ip));
    }
    let exclude: HostList = targets.exclude.iter().map(String::as_str).collect();
    let excluded_by = host.and_then(|h| exclude.matching_rule(h));
    let (rule, rule_errors) = find_rule(paths, &profile.rules, host, ip);
    let listed = matches.iter().any(|m| m.pattern.is_some());
    let targeted = excluded_by.is_none() && (rule.is_some() || targets.all || listed || auto_listed);

    let label = rule.as_ref().map(|r| r.rule.clone());
    let own = rule.as_ref().map(|r| &profile.rules[r.index]);
    let tcp = |level: &fastdpi_config::TcpRule, own: Option<&fastdpi_config::StrategyChain>| {
        let (rule, specs): (_, Vec<String>) = match own {
            Some(c) => (label.clone(), c.specs().map(|(_, s)| s.as_str().to_string()).collect()),
            None => (None, std::iter::once(&level.strategy).chain(&level.fallback).map(|s| s.0.clone()).collect()),
        };
        ChainInfo { rule, enabled: level.enabled, chain: specs }
    };
    let quic = {
        let rule_quic = own.and_then(|r| r.quic.as_ref());
        let action = rule_quic.and_then(|q| q.action).unwrap_or(profile.quic.action);
        let strategy = rule_quic.and_then(|q| q.strategy.as_ref()).unwrap_or(&profile.quic.strategy);
        let from_rule = rule_quic.is_some_and(|q| q.action.is_some() || q.strategy.is_some());
        let mut chain = vec![quic_action_name(action).to_string()];
        if action == QuicAction::Desync {
            chain.push(strategy.0.clone());
        }
        ChainInfo { rule: if from_rule { label.clone() } else { None }, enabled: profile.quic.enabled, chain }
    };
    let learning_key = host.map(|h| match &label {
        Some(label) => format!("{h}{}{label}", fastdpi_policy::rules::KEY_SEPARATOR),
        None => h.to_string(),
    });
    MatchReport {
        host: host.map(str::to_string),
        ip,
        profile: profile.name.clone(),
        all: targets.all,
        auto_listed,
        matches,
        excluded_by,
        tls: targeted.then(|| tcp(&profile.tls, own.and_then(|r| r.tls.as_ref()))),
        http: targeted.then(|| tcp(&profile.http, own.and_then(|r| r.http.as_ref()))),
        quic: targeted.then_some(quic),
        learning_key: learning_key.filter(|_| targeted),
        rule,
        rule_errors,
        targeted,
    }
}

fn quic_action_name(action: QuicAction) -> &'static str {
    match action {
        QuicAction::Pass => "pass",
        QuicAction::Block => "block",
        QuicAction::Desync => "desync",
    }
}

/// `ips` entries and `ip-lists` files holding `ip`, one match per source.
fn address_matches(paths: &Paths, ips: &[String], ip_lists: &[String], ip: IpAddr) -> Vec<ListMatch> {
    let mut out = Vec::new();
    if !ips.is_empty() {
        let pattern = ips.iter().find(|e| e.parse::<IpRange>().is_ok_and(|r| r.contains(ip))).cloned();
        out.push(ListMatch { source: "ips".into(), pattern, error: None });
    }
    for name in ip_lists {
        let path = paths.resolve_list(name);
        let read = paths.read_list(&path).map(|bytes| fastdpi_policy::ipset::parse_bytes(&bytes));
        let (pattern, error) = match read {
            Ok((ranges, _)) => (ranges.into_iter().find(|r| r.contains(ip)).map(|r| r.to_string()), None),
            Err(e) => (None, Some(format!("{}: {e}", path.display()))),
        };
        out.push(ListMatch { source: format!("ip-list {name}"), pattern, error });
    }
    out
}

/// The rule the engine picks: the first whose lists or domains hold the
/// name (and whose `exclude` does not), else the first holding the address
/// (unless its `exclude` names the host). Also returns the rule lists that
/// could not be read.
fn find_rule(
    paths: &Paths,
    rules: &[HostRule],
    host: Option<&str>,
    ip: Option<IpAddr>,
) -> (Option<RuleMatch>, Vec<ListMatch>) {
    let mut errors = Vec::new();
    let excluded = |rule: &HostRule| {
        let exclude: HostList = rule.exclude.iter().map(String::as_str).collect();
        host.is_some_and(|h| exclude.matches(h))
    };
    if let Some(host) = host {
        for (index, rule) in rules.iter().enumerate() {
            let mut found = None;
            for name in &rule.lists {
                match load_profile_list(paths, name) {
                    Ok(list) => {
                        if let Some(pattern) = list.matching_rule(host) {
                            found.get_or_insert(ListMatch {
                                source: format!("list {name}"),
                                pattern: Some(pattern),
                                error: None,
                            });
                        }
                    }
                    Err(e) => errors.push(ListMatch {
                        source: format!("{} list {name}", rule.label(index)),
                        pattern: None,
                        error: Some(e),
                    }),
                }
            }
            if found.is_none() {
                let inline: HostList = rule.domains.iter().map(String::as_str).collect();
                found = inline.matching_rule(host).map(|pattern| ListMatch {
                    source: "domains".into(),
                    pattern: Some(pattern),
                    error: None,
                });
            }
            if let Some(matched) = found
                && !excluded(rule)
            {
                return (Some(RuleMatch { index, rule: rule.label(index), by: "name", matched }), errors);
            }
        }
    }
    if let Some(ip) = ip {
        for (index, rule) in rules.iter().enumerate() {
            if excluded(rule) {
                continue;
            }
            for m in address_matches(paths, &rule.ips, &rule.ip_lists, ip) {
                if m.error.is_some() {
                    errors.push(ListMatch { source: format!("{} {}", rule.label(index), m.source), ..m });
                } else if m.pattern.is_some() {
                    return (Some(RuleMatch { index, rule: rule.label(index), by: "address", matched: m }), errors);
                }
            }
        }
    }
    (None, errors)
}

/// Lists as the policy loads them: built-in name, else the lists folder.
fn load_profile_list(paths: &Paths, name: &str) -> Result<HostList, String> {
    let mut list = HostList::new();
    let result = if builtin::get(name).is_some() {
        list.load_builtin(name).map(drop)
    } else {
        load_list_file(paths, &mut list, &paths.resolve_list(name)).map(drop)
    };
    result.map(|()| list).map_err(|e| e.to_string())
}

/// Learned entries of `profile`: live from a running engine using it, else
/// from the state file. None when neither may be read: the engine shows
/// them only to authorized clients, the file only to administrators.
fn learned_entries(ctx: &Ctx, profile: &str) -> Option<Vec<fastdpi_policy::LearnedEntry>> {
    if let Ok(Some(mut client)) = Client::connect(&ctx.pipe)
        && client.status().is_ok_and(|s| s.profile == profile)
        && let Ok(Response::Learned { entries }) = client.request(&Request::Learned)
    {
        return Some(entries);
    }
    if ctx.elevated {
        // Read with administrator rights: only once the data directory is
        // secured and the file checked (as `fastdpi learned` does it).
        ctx.prepare_data_dir().ok()?;
        crate::datadir::EngineFiles::open(ctx).ok()?.check_state().ok()?;
    }
    LearnedStore::load(&ctx.paths.learned_file(), profile).map(|store| store.entries()).ok()
}

/// A host name, URL or IP address, and the address given with `--ip`.
fn match_target(input: &str, ip: Option<&str>) -> anyhow::Result<(Option<String>, Option<IpAddr>)> {
    let normalized = fastdpi_hostlist::normalize_host_input(input)
        .ok_or_else(|| Failure::usage(format!("'{input}' is not a host name, URL or IP address")))?;
    let given = match ip {
        Some(text) => Some(
            text.trim()
                .parse::<IpAddr>()
                .map_err(|_| Failure::usage(format!("--ip: '{text}' is not an IP address")))?,
        ),
        None => None,
    };
    match normalized.parse::<IpAddr>() {
        Ok(addr) if given.is_some_and(|g| g != addr) => {
            Err(Failure::usage(format!("{input} is an address already; --ip gives another one")).into())
        }
        Ok(addr) => Ok((None, Some(addr))),
        Err(_) => Ok((Some(normalized), given)),
    }
}

fn matches(ctx: &Ctx, input: &str, ip: Option<&str>, profile: Option<&str>) -> anyhow::Result<u8> {
    let (host, ip) = match_target(input, ip)?;
    let name = ctx.profile_or_next(profile)?;
    let store = ctx.store();
    super::require_profile(&store, &name)?;
    let profile = store.load(&name).with_context(|| format!("cannot load profile '{name}'"))?;
    let learned = if host.is_some() { learned_entries(ctx, &profile.name) } else { Some(Vec::new()) };
    let auto_listed = host.as_ref().is_some_and(|host| {
        // By its TLS or its plain-HTTP connections.
        let listed = |e: &&fastdpi_policy::LearnedEntry| {
            e.auto_listed && fastdpi_policy::rules::without_protocol(&e.host) == host.as_str()
        };
        learned.as_deref().unwrap_or_default().iter().any(|e| listed(&e))
    });
    let report = match_report(&ctx.read_paths(), &profile, host.as_deref(), ip, auto_listed);
    if ctx.json() {
        ui::print_json(&report)?;
        return Ok(0);
    }

    let p = ui::out();
    let subject = match (&report.host, report.ip) {
        (Some(host), Some(ip)) => format!("{} at {ip}", p.bold(host)),
        (Some(host), None) => p.bold(host),
        (None, Some(ip)) => format!("{} {}", p.bold(ip), p.dim("(an address without a host name)")),
        (None, None) => unreachable!("match_target gives a host or an address"),
    };
    println!("{subject} in profile {}", p.bold(&report.profile));
    let line = |m: &ListMatch| match (&m.pattern, &m.error) {
        (Some(pattern), _) => format!("{} {:<22} matches {}", p.mark(Tone::Ok), m.source, p.green(pattern)),
        (None, Some(error)) => format!("{} {:<22} {}", p.mark(Tone::Warn), m.source, p.yellow(error)),
        (None, None) => format!("{} {:<22} {}", p.dim("·"), m.source, p.dim("no match")),
    };
    for m in report.matches.iter().chain(&report.rule_errors) {
        println!("  {}", line(m));
    }
    if report.all {
        println!("  {} {:<22} every host is targeted", p.mark(Tone::Ok), "targets.all");
    }
    if report.auto_listed {
        println!("  {} {:<22} added by auto mode", p.mark(Tone::Ok), "auto-hostlist");
    }
    match &report.rule {
        Some(rule) => println!(
            "  {} {:<22} matches {} by {} ({} {})",
            p.mark(Tone::Ok),
            format!("rule {}", rule.rule),
            p.green(rule.matched.pattern.as_deref().unwrap_or_default()),
            rule.by,
            rule.matched.source,
            p.dim(format!("· rules[{}]", rule.index))
        ),
        None if !profile.rules.is_empty() => println!("  {} {:<22} {}", p.dim("·"), "rules", p.dim("no match")),
        None => {}
    }
    match &report.excluded_by {
        Some(pattern) => println!("  {} {:<22} matches {}", p.mark(Tone::Bad), "exclude", p.red(pattern)),
        None if report.host.is_some() && !profile.targets.exclude.is_empty() => {
            println!("  {} {:<22} {}", p.dim("·"), "exclude", p.dim("no match"))
        }
        None => {}
    }
    let verdict = if report.targeted { p.green("yes") } else { p.yellow("no") };
    println!("{} targeted: {verdict}", p.cyan("→"));
    let chain_text = |info: &ChainInfo| {
        let from = match &info.rule {
            Some(rule) => format!("rule {rule}"),
            None => "profile-level".to_string(),
        };
        if !info.enabled {
            return format!("{} {}", p.dim(from), p.dim("off"));
        }
        let mut text = format!("{} {}", p.dim(format!("{from}:")), p.cyan(&info.chain[0]));
        if info.chain.len() > 1 {
            text.push_str(&p.dim(format!(" (+{} fallbacks)", info.chain.len() - 1)));
        }
        text
    };
    for (label, info) in [("tls", &report.tls), ("http", &report.http), ("quic", &report.quic)] {
        if let Some(info) = info {
            println!("  {label:<5} {}", chain_text(info));
        }
    }
    if let Some(key) = &report.learning_key {
        let level_of =
            |key: &str| learned.as_deref().unwrap_or_default().iter().find(|e| e.host == key).map(|e| e.level);
        let mut level = level_of(key).map_or(String::new(), |l| format!(", now at level {l}"));
        // Plain HTTP learns a level of its own.
        let http = format!("{}{key}", fastdpi_policy::rules::HTTP_KEY_PREFIX);
        if let Some(l) = level_of(&http) {
            level.push_str(&format!(", plain HTTP at level {l}"));
        }
        println!("  {}", p.dim(format!("auto mode learns it as {key}{level}")));
    }
    if learned.is_none() {
        ui::note(
            "what auto mode learned is private to administrators and the account running the engine: \
             auto-listed hosts and levels are not shown (run elevated to include them)",
        );
    }
    if !report.targeted && report.excluded_by.is_none() && report.host.is_some() && profile.targets.auto_hostlist {
        ui::tip("auto-hostlist is on: the host is added automatically if it looks blocked");
    }
    let has_ip_targets = !profile.targets.ips.is_empty()
        || !profile.targets.ip_lists.is_empty()
        || profile.rules.iter().any(|r| !r.ips.is_empty() || !r.ip_lists.is_empty());
    if report.ip.is_none() && has_ip_targets {
        ui::tip("the profile also targets addresses: add `--ip ADDRESS` to test the one the host resolves to");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_config::{RuleQuic, StrategyChain};

    fn paths() -> Paths {
        Paths::with_root(std::env::temp_dir().join("fastdpi-no-such-home"))
    }

    fn report(profile: &fastdpi_config::Profile, host: &str, auto_listed: bool) -> MatchReport {
        match_report(&paths(), profile, Some(host), None, auto_listed)
    }

    #[test]
    fn match_report_covers_lists_domains_and_exclude() {
        let mut profile = fastdpi_config::Profile::default();
        profile.targets.lists = vec!["discord".into(), "missing-file".into()];
        profile.targets.domains = vec!["example.org".into()];
        profile.targets.exclude = vec!["cdn.discordapp.com".into()];

        let r = report(&profile, "discord.com", false);
        assert!(r.targeted);
        assert!(r.matches[0].pattern.is_some());
        assert!(r.matches[1].error.is_some());
        assert_eq!(r.matches[2].pattern, None);
        assert_eq!(r.tls.as_ref().unwrap().chain[0], profile.tls.strategy.as_str());
        assert_eq!(r.learning_key.as_deref(), Some("discord.com"));

        let r = report(&profile, "www.example.org", false);
        assert_eq!(r.matches[2].pattern.as_deref(), Some("example.org"));
        assert!(r.targeted);

        let r = report(&profile, "cdn.discordapp.com", false);
        assert_eq!(r.excluded_by.as_deref(), Some("cdn.discordapp.com"));
        assert!(!r.targeted && r.tls.is_none() && r.learning_key.is_none());

        assert!(!report(&profile, "unrelated.test", false).targeted);
        assert!(report(&profile, "unrelated.test", true).targeted);
        profile.targets.all = true;
        assert!(report(&profile, "unrelated.test", false).targeted);
    }

    fn with_rules() -> fastdpi_config::Profile {
        let mut profile = fastdpi_config::Profile::default();
        profile.targets.lists = vec![];
        profile.targets.ips = vec!["192.0.2.0/24".into()];
        profile.targets.exclude = vec!["never.example".into()];
        profile.rules = vec![
            HostRule {
                name: "discord".into(),
                lists: vec!["discord".into()],
                exclude: vec!["status.discord.com".into()],
                tls: Some(StrategyChain { strategy: "split(2)".into(), fallback: vec!["disorder(1)".into()] }),
                ..HostRule::default()
            },
            HostRule {
                domains: vec!["game.example".into()],
                ips: vec!["198.51.100.0/24".into()],
                quic: Some(RuleQuic { action: Some(QuicAction::Desync), strategy: Some("fake(repeat=2)".into()) }),
                ..HostRule::default()
            },
        ];
        profile
    }

    #[test]
    fn rules_decide_by_name_then_by_address() {
        let profile = with_rules();
        let r = report(&profile, "discord.com", false);
        let rule = r.rule.as_ref().unwrap();
        assert_eq!((rule.index, rule.rule.as_str(), rule.by), (0, "discord", "name"));
        assert_eq!(rule.matched.source, "list discord");
        assert!(r.targeted, "a rule targets its hosts");
        let tls = r.tls.as_ref().unwrap();
        assert_eq!(tls.rule.as_deref(), Some("discord"));
        assert_eq!(tls.chain, ["split(2)", "disorder(1)"]);
        let http = r.http.as_ref().unwrap();
        assert_eq!((http.rule.as_deref(), http.chain[0].as_str()), (None, profile.http.strategy.as_str()));
        assert_eq!(r.quic.as_ref().unwrap().chain, ["block"]);
        assert_eq!(r.learning_key.as_deref(), Some("discord.com#discord"));

        // The rule's exclude skips it; nothing else targets the host.
        let r = report(&profile, "status.discord.com", false);
        assert!(r.rule.is_none() && !r.targeted);

        // By address, for a name no rule lists, and for an address alone.
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let r = match_report(&paths(), &profile, Some("other.example"), Some(ip), false);
        let rule = r.rule.as_ref().unwrap();
        assert_eq!(
            (rule.rule.as_str(), rule.by, rule.matched.pattern.as_deref()),
            ("rules[1]", "address", Some("198.51.100.0/24"))
        );
        assert_eq!(r.quic.as_ref().unwrap().chain, ["desync", "fake(repeat=2)"]);
        assert_eq!(r.quic.as_ref().unwrap().rule.as_deref(), Some("rules[1]"));
        assert_eq!(r.learning_key.as_deref(), Some("other.example#rules[1]"));
        let r = match_report(&paths(), &profile, None, Some(ip), false);
        assert!(r.targeted && r.rule.is_some() && r.learning_key.is_none());
        // A name a rule lists wins over the address.
        let r = match_report(&paths(), &profile, Some("discord.com"), Some(ip), false);
        assert_eq!(r.rule.unwrap().rule, "discord");
    }

    #[test]
    fn address_targets() {
        let profile = with_rules();
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        let r = match_report(&paths(), &profile, None, Some(ip), false);
        assert_eq!(r.matches, [ListMatch { source: "ips".into(), pattern: Some("192.0.2.0/24".into()), error: None }]);
        assert!(r.targeted && r.rule.is_none());
        assert_eq!(r.tls.unwrap().rule, None);
        let r = match_report(&paths(), &profile, None, Some("203.0.113.1".parse().unwrap()), false);
        assert!(!r.targeted);
        // The profile's exclude wins over the address.
        let r = match_report(&paths(), &profile, Some("never.example"), Some(ip), false);
        assert!(!r.targeted);

        let mut profile = profile;
        profile.targets.ip_lists = vec!["no-such-list".into()];
        let r = match_report(&paths(), &profile, None, Some(ip), false);
        assert!(r.matches[1].error.is_some(), "{:?}", r.matches);
    }

    #[test]
    fn match_targets() {
        assert_eq!(match_target("https://Discord.com/app", None).unwrap(), (Some("discord.com".into()), None));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(match_target("192.0.2.1", None).unwrap(), (None, Some(ip)));
        assert_eq!(match_target("discord.com", Some("192.0.2.1")).unwrap(), (Some("discord.com".into()), Some(ip)));
        assert_eq!(match_target("[2001:db8::1]", None).unwrap().1, Some("2001:db8::1".parse().unwrap()));
        assert!(match_target("discord.com", Some("nope")).is_err());
        assert!(match_target("192.0.2.1", Some("192.0.2.2")).is_err());
        assert!(match_target("not a host", None).is_err());
    }
}

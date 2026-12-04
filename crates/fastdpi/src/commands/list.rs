//! `fastdpi list show|cat|match`: host lists.

use crate::cli::ListCommand;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ipc::{Request, Response};
use crate::ui::{self, Tone};
use anyhow::Context as _;
use fastdpi_config::Paths;
use fastdpi_hostlist::{HostList, builtin};
use fastdpi_policy::LearnedStore;
use serde::Serialize;
use std::path::{Path, PathBuf};

pub fn dispatch(ctx: &Ctx, command: ListCommand) -> anyhow::Result<u8> {
    match command {
        ListCommand::Show => show(ctx),
        ListCommand::Cat { name } => cat(ctx, &name),
        ListCommand::Match { host, profile } => matches(ctx, &host, profile.as_deref()),
    }
}

/// Loads a built-in list or a list file: a name in the lists folder (as
/// profiles reference them), else a path.
pub fn load_list(paths: &Paths, name: &str) -> anyhow::Result<HostList> {
    let mut list = HostList::new();
    if builtin::get(name).is_some() {
        list.load_builtin(name)?;
        return Ok(list);
    }
    let path = locate_file(paths, name).ok_or_else(|| {
        Failure::new(format!("host list '{name}' not found")).hint("see the available lists with `fastdpi list show`")
    })?;
    list.load_file(&path)?;
    Ok(list)
}

fn locate_file(paths: &Paths, name: &str) -> Option<PathBuf> {
    let in_lists = paths.resolve_list(name);
    if in_lists.is_file() {
        return Some(in_lists);
    }
    let given = Path::new(name);
    given.is_file().then(|| given.to_path_buf())
}

/// `*.txt` files of the lists folder, sorted by name.
fn user_lists(paths: &Paths) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(paths.lists_dir()) else { return Vec::new() };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("txt")))
        .collect();
    files.sort();
    files
}

#[derive(Serialize)]
struct ListInfo {
    name: String,
    source: &'static str,
    description: String,
    patterns: usize,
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
            path: None,
        });
    }
    for path in user_lists(&ctx.paths) {
        let mut hosts = HostList::new();
        let (patterns, description) = match hosts.load_file(&path) {
            Ok(_) => (hosts.len(), String::new()),
            Err(e) => (0, format!("error: {e}")),
        };
        let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        lists.push(ListInfo { name, source: "user", description, patterns, path: Some(path) });
    }
    if ctx.json() {
        ui::print_json(&lists)?;
        return Ok(0);
    }
    let mut table = ui::table(["List", "Source", "Patterns", "Description"]);
    for list in &lists {
        let source_tone = if list.source == "user" { Tone::Info } else { Tone::Dim };
        let description_tone = if list.description.starts_with("error:") { Tone::Bad } else { Tone::Plain };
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
    let list = load_list(&ctx.paths, name)?;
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

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ListMatch {
    /// `list <name>`, `domains` or `exclude`.
    pub source: String,
    pub rule: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MatchReport {
    pub host: String,
    pub profile: String,
    pub all: bool,
    pub auto_listed: bool,
    pub matches: Vec<ListMatch>,
    pub excluded_by: Option<String>,
    pub targeted: bool,
}

/// Which lists and rules of `profile` target `host`.
pub fn match_report(paths: &Paths, profile: &fastdpi_config::Profile, host: &str, auto_listed: bool) -> MatchReport {
    let targets = &profile.targets;
    let mut matches = Vec::new();
    for name in &targets.lists {
        let (rule, error) = match load_profile_list(paths, name) {
            Ok(list) => (list.matching_rule(host), None),
            Err(e) => (None, Some(e)),
        };
        matches.push(ListMatch { source: format!("list {name}"), rule, error });
    }
    if !targets.domains.is_empty() {
        let inline: HostList = targets.domains.iter().map(String::as_str).collect();
        matches.push(ListMatch { source: "domains".into(), rule: inline.matching_rule(host), error: None });
    }
    let exclude: HostList = targets.exclude.iter().map(String::as_str).collect();
    let excluded_by = exclude.matching_rule(host);
    let included = matches.iter().any(|m| m.rule.is_some());
    MatchReport {
        host: host.to_string(),
        profile: profile.name.clone(),
        all: targets.all,
        auto_listed,
        targeted: excluded_by.is_none() && (targets.all || included || auto_listed),
        matches,
        excluded_by,
    }
}

/// Lists as the policy loads them: built-in name, else the lists folder.
fn load_profile_list(paths: &Paths, name: &str) -> Result<HostList, String> {
    let mut list = HostList::new();
    let result = if builtin::get(name).is_some() {
        list.load_builtin(name).map(drop)
    } else {
        list.load_file(&paths.resolve_list(name)).map(drop)
    };
    result.map(|()| list).map_err(|e| e.to_string())
}

/// Learned entries of `profile`: live from a running engine using it, else
/// from the state file.
fn learned_entries(ctx: &Ctx, profile: &str) -> Vec<fastdpi_policy::LearnedEntry> {
    if let Ok(Some(mut client)) = Client::connect(&ctx.pipe)
        && client.status().is_ok_and(|s| s.profile == profile)
        && let Ok(Response::Learned { entries }) = client.request(&Request::Learned)
    {
        return entries;
    }
    LearnedStore::load(&ctx.paths.learned_file(), profile).map(|store| store.entries()).unwrap_or_default()
}

fn matches(ctx: &Ctx, input: &str, profile: Option<&str>) -> anyhow::Result<u8> {
    let host = fastdpi_hostlist::normalize_host_input(input)
        .ok_or_else(|| Failure::usage(format!("'{input}' is not a host name or URL")))?;
    let name = ctx.profile_or_default(profile)?;
    let store = ctx.store();
    super::require_profile(&store, &name)?;
    let profile = store.load(&name).with_context(|| format!("cannot load profile '{name}'"))?;
    let auto_listed = learned_entries(ctx, &profile.name).iter().any(|e| e.host == host && e.auto_listed);
    let report = match_report(&ctx.paths, &profile, &host, auto_listed);
    if ctx.json() {
        ui::print_json(&report)?;
        return Ok(0);
    }

    let p = ui::out();
    println!("{} in profile {}", p.bold(&report.host), p.bold(&report.profile));
    for m in &report.matches {
        let line = match (&m.rule, &m.error) {
            (Some(rule), _) => format!("{} {:<22} matches {}", p.mark(Tone::Ok), m.source, p.green(rule)),
            (None, Some(error)) => format!("{} {:<22} {}", p.mark(Tone::Warn), m.source, p.yellow(error)),
            (None, None) => format!("{} {:<22} {}", p.dim("·"), m.source, p.dim("no match")),
        };
        println!("  {line}");
    }
    if report.all {
        println!("  {} {:<22} every host is targeted", p.mark(Tone::Ok), "targets.all");
    }
    if report.auto_listed {
        println!("  {} {:<22} added by auto mode", p.mark(Tone::Ok), "auto-hostlist");
    }
    match &report.excluded_by {
        Some(rule) => println!("  {} {:<22} matches {}", p.mark(Tone::Bad), "exclude", p.red(rule)),
        None if !profile.targets.exclude.is_empty() => {
            println!("  {} {:<22} {}", p.dim("·"), "exclude", p.dim("no match"))
        }
        None => {}
    }
    let verdict = if report.targeted { p.green("yes") } else { p.yellow("no") };
    println!("{} targeted: {verdict}", p.cyan("→"));
    if !report.targeted && report.excluded_by.is_none() && profile.targets.auto_hostlist {
        ui::tip("auto-hostlist is on: the host is added automatically if it looks blocked");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_report_covers_lists_domains_and_exclude() {
        let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-no-such-home"));
        let mut profile = fastdpi_config::Profile::default();
        profile.targets.lists = vec!["discord".into(), "missing-file".into()];
        profile.targets.domains = vec!["example.org".into()];
        profile.targets.exclude = vec!["cdn.discordapp.com".into()];

        let report = match_report(&paths, &profile, "discord.com", false);
        assert!(report.targeted);
        assert!(report.matches[0].rule.is_some());
        assert!(report.matches[1].error.is_some());
        assert_eq!(report.matches[2].rule, None);

        let report = match_report(&paths, &profile, "www.example.org", false);
        assert_eq!(report.matches[2].rule.as_deref(), Some("example.org"));
        assert!(report.targeted);

        let report = match_report(&paths, &profile, "cdn.discordapp.com", false);
        assert_eq!(report.excluded_by.as_deref(), Some("cdn.discordapp.com"));
        assert!(!report.targeted);

        assert!(!match_report(&paths, &profile, "unrelated.test", false).targeted);
        assert!(match_report(&paths, &profile, "unrelated.test", true).targeted);
        profile.targets.all = true;
        assert!(match_report(&paths, &profile, "unrelated.test", false).targeted);
    }
}

//! `fastdpi list …`: built-in and user host lists.

use crate::cli::ListCommand;
use crate::ctx::Ctx;
use crate::error::{hinted, usage};
use crate::guard;
use crate::ui::{self, Glyph, TableBuilder, Tone};
use anyhow::Context as _;
use fastdpi_config::Profile;
use fastdpi_hostlist::HostList;
use std::path::{Path, PathBuf};

pub fn run(ctx: &Ctx, cmd: &ListCommand) -> anyhow::Result<()> {
    match cmd {
        ListCommand::Show => show(ctx),
        ListCommand::Cat { name } => cat(ctx, name),
        ListCommand::Match { host, profile } => match_host(ctx, host, profile.as_deref()),
    }
}

/// User list files (`*.txt`, `*.list`, …) in the lists directory.
fn user_lists(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

fn show(ctx: &Ctx) -> anyhow::Result<()> {
    let default = ctx.load_profile(&ctx.default_profile_name()).ok();
    let used = |name: &str| {
        default
            .as_ref()
            .is_some_and(|p| p.targets.lists.iter().any(|l| l.eq_ignore_ascii_case(name)))
    };
    let mut rows: Vec<(String, &'static str, usize, String, Option<String>)> = Vec::new();
    for b in fastdpi_hostlist::builtin::all() {
        let mut list = HostList::new();
        let count = list.load_builtin(b.name).map(|_| list.len()).unwrap_or(0);
        rows.push((
            b.name.to_owned(),
            "built-in",
            count,
            b.description.to_owned(),
            None,
        ));
    }
    let dir = ctx.paths.lists_dir();
    for path in user_lists(&dir) {
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut list = HostList::new();
        let (count, error) = match list.load_file(&path) {
            Ok(_) => (list.len(), None),
            Err(e) => (0, Some(e.to_string())),
        };
        rows.push((name, "user", count, path.display().to_string(), error));
    }
    if ctx.json() {
        let json: Vec<serde_json::Value> = rows
            .iter()
            .map(|(name, source, count, desc, error)| {
                serde_json::json!({
                    "name": name, "source": source, "patterns": count,
                    "description": desc, "in_default_profile": used(name), "error": error,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    let mut table = TableBuilder::new(&["", "name", "source", "patterns", "description"]);
    for (name, source, count, desc, error) in &rows {
        let desc = match error {
            Some(e) => table.cell(format!("error: {e}"), Tone::Bad),
            None if *source == "user" => table.cell(desc, Tone::Dim),
            None => table.cell(desc, Tone::Plain),
        };
        table.row(vec![
            table.cell(if used(name) { "*" } else { "" }, Tone::Ok),
            table.cell(name, Tone::Bold),
            table.cell(
                *source,
                if *source == "user" {
                    Tone::Info
                } else {
                    Tone::Dim
                },
            ),
            table.cell(ui::count(*count as u64), Tone::Plain),
            desc,
        ]);
    }
    table.print();
    ui::say(ui::note(&format!(
        "\n* targeted by the default profile {} add your own lists as text files in {}",
        ui::g(Glyph::Sep),
        dir.display()
    )));
    Ok(())
}

/// Loads a list by reference: built-in name, path, or `<root>/lists` file.
fn load_named(ctx: &Ctx, name: &str) -> anyhow::Result<(String, HostList)> {
    let mut list = HostList::new();
    if let Some(b) = fastdpi_hostlist::builtin::get(name) {
        list.load_builtin(b.name)?;
        return Ok((b.name.to_owned(), list));
    }
    let direct = Path::new(name);
    let path = if direct.is_file() {
        direct.to_path_buf()
    } else {
        ctx.paths.resolve_list(name)
    };
    if !path.is_file() {
        return Err(hinted(
            anyhow::anyhow!("no list named '{name}'"),
            "see the available lists with `fastdpi list show`",
        ));
    }
    list.load_file(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok((path.display().to_string(), list))
}

fn cat(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    let (_, list) = load_named(ctx, name)?;
    let patterns = list.patterns();
    if ctx.json() {
        println!("{}", serde_json::to_string_pretty(&patterns)?);
        return Ok(());
    }
    for p in patterns {
        println!("{p}");
    }
    Ok(())
}

/// One list that matched a host.
#[derive(Debug, PartialEq, Eq)]
pub struct ListMatch {
    pub list: String,
    pub rule: String,
}

/// Every built-in list whose patterns match `host`.
pub fn builtin_matches(host: &str) -> Vec<ListMatch> {
    fastdpi_hostlist::builtin::all()
        .iter()
        .filter_map(|b| {
            let mut list = HostList::new();
            list.load_builtin(b.name).ok()?;
            list.matching_rule(host).map(|rule| ListMatch {
                list: b.name.to_owned(),
                rule,
            })
        })
        .collect()
}

/// How a profile treats a host.
#[derive(Debug, PartialEq, Eq)]
pub enum Targeting {
    /// Excluded by `targets.exclude` (the rule).
    Excluded(String),
    /// `targets.all = true`.
    All,
    /// Matched by these lists / inline domains.
    Listed(Vec<ListMatch>),
    /// Not targeted.
    No { auto_hostlist: bool },
}

/// Explains why `profile` does (not) target `host`, from its own lists.
pub fn explain_targeting(
    profile: &Profile,
    paths: &fastdpi_config::Paths,
    host: &str,
) -> Targeting {
    let t = &profile.targets;
    let mut exclude = HostList::new();
    for p in &t.exclude {
        exclude.insert(p);
    }
    if let Some(rule) = exclude.matching_rule(host) {
        return Targeting::Excluded(rule);
    }
    if t.all {
        return Targeting::All;
    }
    let mut matches = Vec::new();
    for name in &t.lists {
        let mut list = HostList::new();
        let loaded = if fastdpi_hostlist::builtin::get(name).is_some() {
            list.load_builtin(name).is_ok()
        } else {
            list.load_file(&paths.resolve_list(name)).is_ok()
        };
        if loaded && let Some(rule) = list.matching_rule(host) {
            matches.push(ListMatch {
                list: name.clone(),
                rule,
            });
        }
    }
    let mut inline = HostList::new();
    for d in &t.domains {
        inline.insert(d);
    }
    if let Some(rule) = inline.matching_rule(host) {
        matches.push(ListMatch {
            list: "targets.domains".to_owned(),
            rule,
        });
    }
    if matches.is_empty() {
        Targeting::No {
            auto_hostlist: t.auto_hostlist,
        }
    } else {
        Targeting::Listed(matches)
    }
}

fn match_host(ctx: &Ctx, input: &str, profile: Option<&str>) -> anyhow::Result<()> {
    let Some(host) = fastdpi_hostlist::normalize_host_input(input) else {
        return Err(usage(
            format!("'{input}' is not a host name"),
            "example: `fastdpi list match discord.com`",
        ));
    };
    let profile_name = profile.map_or_else(|| ctx.default_profile_name(), str::to_owned);
    let profile = ctx.load_profile(&profile_name)?;
    let builtin = builtin_matches(&host);
    let targeting = explain_targeting(&profile, &ctx.paths, &host);
    // The authoritative answer comes from the compiled profile.
    let compiled = guard::catch(|| fastdpi_policy::CompiledProfile::compile(&profile, &ctx.paths));
    let (targeted, strategy, compile_error) = match compiled {
        Ok(Ok(c)) => {
            let targeted = c.hosts.matches(&host);
            let strategy = c
                .strategy_label(fastdpi_proto::Protocol::Tls, 0)
                .map(str::to_owned);
            (targeted, strategy, None)
        }
        Ok(Err(e)) => (
            !matches!(targeting, Targeting::Excluded(_) | Targeting::No { .. }),
            None,
            Some(e.to_string()),
        ),
        Err(_) => (
            !matches!(targeting, Targeting::Excluded(_) | Targeting::No { .. }),
            Some(profile.tls.strategy.to_string()),
            None,
        ),
    };
    let learned = super::learned::read_entries(&ctx.paths.learned_file(), &profile_name)
        .unwrap_or_default()
        .into_iter()
        .find(|e| e.host == host);

    if ctx.json() {
        let json = serde_json::json!({
            "host": host,
            "builtin_lists": builtin.iter().map(|m| serde_json::json!({"list": m.list, "rule": m.rule})).collect::<Vec<_>>(),
            "profile": profile_name,
            "targeted": targeted,
            "tls_strategy": strategy,
            "learned": learned,
            "compile_error": compile_error,
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }

    println!("{}", ui::bold(&host));
    if builtin.is_empty() {
        println!("  {} in no built-in list", ui::mark(Glyph::Off));
    } else {
        let width = builtin.iter().map(|m| m.list.len()).max().unwrap_or(0);
        for m in &builtin {
            println!(
                "  {} {}  {}",
                ui::mark(Glyph::Ok),
                ui::pad(&m.list, width),
                ui::dim(format!("rule {}", m.rule))
            );
        }
    }
    println!();
    let verdict = match &targeting {
        Targeting::Excluded(rule) => format!(
            "{} not touched {} excluded by {}",
            ui::mark(Glyph::Off),
            ui::g(Glyph::Sep),
            ui::bold(rule)
        ),
        Targeting::All => format!(
            "{} targeted {} targets.all = true",
            ui::mark(Glyph::On),
            ui::g(Glyph::Sep)
        ),
        Targeting::Listed(m) => {
            let via: Vec<String> = m
                .iter()
                .map(|m| format!("{} ({})", m.list, m.rule))
                .collect();
            format!(
                "{} targeted {} via {}",
                ui::mark(Glyph::On),
                ui::g(Glyph::Sep),
                via.join(", ")
            )
        }
        Targeting::No { auto_hostlist } => format!(
            "{} not targeted{}",
            ui::mark(Glyph::Off),
            if *auto_hostlist {
                format!(
                    " {} auto-hostlist adds it if its connections look blocked",
                    ui::g(Glyph::Sep)
                )
            } else {
                String::new()
            }
        ),
    };
    println!("profile {}: {verdict}", ui::bold(&profile_name));
    if targeted {
        let (level, strategy) = match &learned {
            Some(entry) if entry.level > 0 => {
                let chain: Vec<String> = profile.tls.chain().map(|s| s.to_string()).collect();
                let label = chain
                    .get(entry.level)
                    .or(chain.last())
                    .cloned()
                    .unwrap_or_default();
                (format!(" (learned level {})", entry.level), Some(label))
            }
            _ => (String::new(), strategy),
        };
        if let Some(s) = strategy {
            println!(
                "  {} tls strategy {}{}",
                ui::dim(ui::g(Glyph::Arrow)),
                s,
                ui::dim(level)
            );
        }
    } else if learned.as_ref().is_some_and(|e| e.auto_listed) {
        println!(
            "  {} auto-listed by smart mode {} treated as targeted while auto-hostlist is on",
            ui::mark(Glyph::Warn),
            ui::g(Glyph::Sep)
        );
    }
    if let Some(e) = compile_error {
        ui::warning(format!("profile {profile_name} does not compile: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> fastdpi_config::Paths {
        fastdpi_config::Paths::with_root(std::env::temp_dir().join("fastdpi-cli-list-none"))
    }

    #[test]
    fn discord_is_in_builtin_lists() {
        let m = builtin_matches("gateway.discord.gg");
        let lists: Vec<&str> = m.iter().map(|m| m.list.as_str()).collect();
        assert!(lists.contains(&"discord"), "{lists:?}");
        assert!(lists.contains(&"common"), "{lists:?}");
        assert!(builtin_matches("example.invalid").is_empty());
    }

    #[test]
    fn targeting_explanations() {
        let mut p = Profile::default();
        match explain_targeting(&p, &paths(), "discord.com") {
            Targeting::Listed(m) => assert!(m.iter().any(|m| m.list == "discord")),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            explain_targeting(&p, &paths(), "example.invalid"),
            Targeting::No {
                auto_hostlist: true
            }
        );
        p.targets.domains = vec!["example.invalid".into()];
        match explain_targeting(&p, &paths(), "www.example.invalid") {
            Targeting::Listed(m) => assert_eq!(m[0].list, "targets.domains"),
            other => panic!("{other:?}"),
        }
        p.targets.exclude = vec!["cdn.discordapp.com".into()];
        assert_eq!(
            explain_targeting(&p, &paths(), "x.cdn.discordapp.com"),
            Targeting::Excluded("cdn.discordapp.com".into())
        );
        p.targets.all = true;
        assert_eq!(
            explain_targeting(&p, &paths(), "anything.test"),
            Targeting::All
        );
    }
}

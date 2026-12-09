//! `fastdpi learned`: what auto mode has learned, and forgetting it.

use crate::cli::LearnedArgs;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ipc::{Request, Response};
use crate::ui::{self, Tone};
use fastdpi_policy::rules::{KEY_SEPARATOR, host_of, protocol_of, rule_of};
use fastdpi_policy::{LearnedEntry, LearnedStore, LearnedStrategy, RuleKind};

/// What `--forget HOST [--rule RULE]` names: the host (with its entries
/// under every rule), or `host#rule`, one rule's entry. The host part may
/// be a URL; `HOST#RULE` spells the rule as `--rule` does.
pub fn forget_target(input: &str, rule: Option<&str>) -> anyhow::Result<String> {
    let (host_input, key_rule) = match input.split_once(KEY_SEPARATOR) {
        Some((host, rule)) => (host, Some(rule.trim())),
        None => (input, None),
    };
    let rule = match (key_rule, rule.map(str::trim)) {
        (Some(a), Some(b)) if a != b => {
            return Err(Failure::usage(format!("'{input}' names rule '{a}', but --rule says '{b}'")).into());
        }
        (a, b) => a.or(b),
    };
    if rule.is_some_and(|r| r.is_empty() || r.contains(char::is_whitespace) || r.contains(KEY_SEPARATOR)) {
        return Err(Failure::usage(format!("'{}' is not a rule name", rule.unwrap_or_default()))
            .hint("use the rule's name, or rules[N] for an unnamed rule, as `fastdpi learned` shows it")
            .into());
    }
    let host = fastdpi_hostlist::normalize_host_input(host_input)
        .ok_or_else(|| Failure::usage(format!("'{host_input}' is not a host name")))?;
    Ok(match rule {
        Some(rule) => format!("{host}{KEY_SEPARATOR}{rule}"),
        None => host,
    })
}

/// `discord.com`, or `discord.com under rule discord`.
fn describe_target(target: &str) -> String {
    match rule_of(target) {
        Some(rule) => format!("{} under rule {rule}", host_of(target)),
        None => target.to_string(),
    }
}

pub fn learned(ctx: &Ctx, args: LearnedArgs) -> anyhow::Result<u8> {
    let forget_host = match &args.forget {
        Some(input) => Some(forget_target(input, args.rule.as_deref())?),
        None => None,
    };
    let forgetting = forget_host.is_some() || args.all;
    if let Some(name) = &args.profile {
        super::require_profile(&ctx.store(), name)?;
    }

    // A running engine owns the state of its active profile.
    if let Some(mut client) = Client::connect(&ctx.pipe)? {
        let active = client.status()?.profile;
        if args.profile.as_ref().is_none_or(|p| *p == active) {
            if forgetting {
                match client.request(&Request::Forget { host: forget_host.clone() })? {
                    Response::Ok { message } => {
                        ui::success(message.unwrap_or_else(|| "forgotten".into()));
                    }
                    Response::Error { message } => return Err(crate::client::refusal(message)),
                    other => return Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
                }
                return Ok(0);
            }
            let entries = match client.request(&Request::Learned)? {
                Response::Learned { entries } => entries,
                Response::Error { message } => return Err(crate::client::refusal(message)),
                other => return Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
            };
            return print_entries(ctx, &active, &entries, true);
        }
        if forgetting {
            return Err(Failure::new(format!(
                "the running engine uses profile '{active}' and would overwrite changes to '{}'",
                args.profile.as_deref().unwrap_or_default()
            ))
            .hint("stop it first (`fastdpi stop`), or switch to that profile with `fastdpi use`")
            .into());
        }
    }

    // No engine (or another profile): the state file.
    let profile = ctx.profile_or_next(args.profile.as_deref())?;
    let path = ctx.paths.learned_file();
    if ctx.elevated {
        // Read and maybe rewritten with administrator rights: only once
        // the data directory is secured and the file checked.
        ctx.prepare_data_dir()?;
        crate::datadir::EngineFiles::open(ctx)?.check_state()?;
    }
    let mut store = LearnedStore::load(&path, &profile).map_err(|e| {
        let private = std::fs::File::open(&path).is_err_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied);
        let failure = Failure::new(e.to_string());
        if private {
            // It names the hosts every user of this computer connects to.
            failure.hint("the learned state is readable by administrators only: run this from an elevated terminal")
        } else {
            failure
        }
    })?;
    if forgetting {
        let removed = match &forget_host {
            Some(target) => store.forget(target),
            None => store.clear(),
        };
        if removed > 0 {
            store.save()?;
        }
        if let (Some(target), 0) = (&forget_host, removed) {
            ui::note(format!("nothing learned about {} in profile {profile}", describe_target(target)));
        } else {
            let what = if removed == 1 { "entry" } else { "entries" };
            ui::success(format!("forgot {removed} learned {what} of profile {profile}"));
        }
        return Ok(0);
    }
    print_entries(ctx, &profile, &store.entries(), false)
}

/// An entry for `--json`: `host` is the plain host name, `rule` the
/// `[[rules]]` entry it was learned under (null for the profile-level
/// chains), `protocol` the connections it was learned from (`"tls"`, or
/// `"http"` for plain HTTP) and `key` the learning key (`host#rule`, behind
/// `http:` for plain HTTP); `--forget` takes it without `http:`.
/// `strategy` is `{ "chain": "tls" | "http", "text": ... }`, the strategy
/// the level stands for, or null for entries from before fastdpi kept it.
fn entry_json(entry: &LearnedEntry) -> serde_json::Value {
    let mut value = serde_json::to_value(entry).unwrap_or_default();
    if let Some(map) = value.as_object_mut() {
        map.insert("host".into(), host_of(&entry.host).into());
        map.insert("rule".into(), rule_of(&entry.host).into());
        map.insert("protocol".into(), protocol_of(&entry.host).as_str().into());
        map.insert("key".into(), entry.host.clone().into());
    }
    value
}

/// The strategy column: the strategy, marked when it is in an HTTP chain.
fn strategy_cell(strategy: Option<&LearnedStrategy>) -> comfy_table::Cell {
    match strategy {
        Some(s) if s.chain == RuleKind::Http => ui::cell(format!("{} (http)", s.text), Tone::Plain),
        Some(s) => ui::cell(&s.text, Tone::Plain),
        None => ui::cell("-", Tone::Dim),
    }
}

fn print_entries(ctx: &Ctx, profile: &str, entries: &[LearnedEntry], live: bool) -> anyhow::Result<u8> {
    if ctx.json() {
        ui::print_json(&entries.iter().map(entry_json).collect::<Vec<_>>())?;
        return Ok(0);
    }
    let source = if live { "running engine" } else { "state file" };
    if entries.is_empty() {
        ui::note(format!("nothing learned yet for profile {profile} ({source})"));
        return Ok(0);
    }
    // The rule column only when some level indexes a rule's chain, the
    // protocol column when plain HTTP learned levels of its own.
    let rules = entries.iter().any(|e| rule_of(&e.host).is_some());
    let protocols = entries.iter().any(|e| protocol_of(&e.host) == RuleKind::Http);
    let mut header = vec!["Host"];
    if rules {
        header.push("Rule");
    }
    if protocols {
        header.push("Protocol");
    }
    header.extend(["Level", "Strategy", "Auto-listed", "Successes", "Failures", "Last success", "Last failure"]);
    let mut table = ui::table(header);
    // A host's entries together: by host, then rule, TLS before HTTP.
    let mut sorted: Vec<&LearnedEntry> = entries.iter().collect();
    sorted.sort_by_key(|e| (host_of(&e.host), rule_of(&e.host), protocol_of(&e.host) == RuleKind::Http));
    for e in sorted {
        let mut row = vec![ui::cell(host_of(&e.host), Tone::Plain)];
        if rules {
            row.push(match rule_of(&e.host) {
                Some(rule) => ui::cell(rule, Tone::Info),
                None => ui::cell("-", Tone::Dim),
            });
        }
        if protocols {
            row.push(ui::cell(protocol_of(&e.host).as_str(), Tone::Plain));
        }
        row.extend([
            ui::cell(e.level, if e.level > 0 { Tone::Warn } else { Tone::Plain }),
            strategy_cell(e.strategy.as_ref()),
            ui::cell(if e.auto_listed { "yes" } else { "no" }, if e.auto_listed { Tone::Info } else { Tone::Dim }),
            ui::cell(e.successes, Tone::Ok),
            ui::cell(e.failures, if e.failures > 0 { Tone::Bad } else { Tone::Plain }),
            ui::cell(ui::ago(e.last_success), Tone::Plain),
            ui::cell(ui::ago(e.last_failure), Tone::Plain),
        ]);
        table.add_row(row);
    }
    println!("{table}");
    let mut tip = format!(
        "profile {profile} ({source}) · level = position in the strategy chain, which follows its strategy when          the chain changes · forget with `fastdpi learned --forget HOST`"
    );
    if rules {
        tip.push_str(
            " (every rule) or `--forget HOST --rule RULE`; a rule's level indexes its own chain, `-` the profile's",
        );
    }
    if protocols {
        tip.push_str(" · TLS and plain HTTP learn separate levels; forgetting a host forgets both");
    }
    ui::tip(tip);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::{FakeBackend, temp_home, test_ctx, unique_pipe};
    use crate::server::{Backend, ControlServer};
    use fastdpi_config::DEFAULT_PROFILE;

    fn args(forget: Option<&str>, all: bool, profile: Option<&str>) -> LearnedArgs {
        LearnedArgs { forget: forget.map(str::to_string), rule: None, all, profile: profile.map(str::to_string) }
    }

    fn entry(key: &str) -> LearnedEntry {
        LearnedEntry {
            host: key.into(),
            level: 1,
            auto_listed: false,
            successes: 1,
            failures: 0,
            last_success: Some(1),
            last_failure: None,
            updated: 1,
            strategy: None,
        }
    }

    #[test]
    fn forget_targets() {
        assert_eq!(forget_target("https://Discord.com/app", None).unwrap(), "discord.com");
        assert_eq!(forget_target("discord.com", Some("discord")).unwrap(), "discord.com#discord");
        assert_eq!(forget_target("Discord.com#rules[1]", None).unwrap(), "discord.com#rules[1]");
        assert_eq!(forget_target("discord.com#discord", Some("discord")).unwrap(), "discord.com#discord");
        for (input, rule) in [
            ("discord.com#discord", Some("roblox")),
            ("discord.com#", None),
            ("discord.com", Some("two words")),
            ("not a host", None),
        ] {
            let err = forget_target(input, rule).unwrap_err();
            assert_eq!(crate::error::report(&err).code, crate::error::EXIT_USAGE, "{input} {rule:?}");
        }
    }

    #[test]
    fn json_entries_split_the_key() {
        let value = entry_json(&entry("discord.com#discord"));
        assert_eq!(value["host"], "discord.com");
        assert_eq!(value["rule"], "discord");
        assert_eq!(value["key"], "discord.com#discord");
        assert_eq!(value["level"], 1);
        assert_eq!(value["protocol"], "tls");
        let value = entry_json(&entry("a.example"));
        assert_eq!(
            (&value["host"], &value["rule"], &value["key"]),
            (&"a.example".into(), &serde_json::Value::Null, &"a.example".into())
        );
        let value = entry_json(&entry("http:a.example#discord"));
        assert_eq!(
            (&value["host"], &value["rule"], &value["protocol"], &value["key"]),
            (&"a.example".into(), &"discord".into(), &"http".into(), &"http:a.example#discord".into())
        );
        assert_eq!(value["strategy"], serde_json::Value::Null);
        let pinned = LearnedEntry {
            strategy: Some(LearnedStrategy { chain: RuleKind::Http, text: "split(2)".into() }),
            ..entry("a.example")
        };
        let value = entry_json(&pinned);
        assert_eq!((&value["strategy"]["chain"], &value["strategy"]["text"]), (&"http".into(), &"split(2)".into()));
    }

    #[test]
    fn strategy_cells() {
        let tls = LearnedStrategy { chain: RuleKind::Tls, text: "fake(ttl=auto) disorder(2)".into() };
        let http = LearnedStrategy { chain: RuleKind::Http, text: "split(2)".into() };
        assert_eq!(strategy_cell(Some(&tls)).content(), "fake(ttl=auto) disorder(2)");
        assert_eq!(strategy_cell(Some(&http)).content(), "split(2) (http)");
        assert_eq!(strategy_cell(None).content(), "-");
    }

    #[test]
    fn forgetting_offline_covers_rule_entries() {
        let home = temp_home("learned-rules");
        let ctx = test_ctx(&home, &unique_pipe());
        let path = ctx.paths.learned_file();
        // Without -p: the namespace of the default profile.
        let mut store = LearnedStore::load(&path, DEFAULT_PROFILE).unwrap();
        for key in
            ["a.example", "a.example#discord", "a.example#rules[1]", "http:a.example#rules[1]", "b.example#discord"]
        {
            store.upsert(entry(key));
        }
        store.save().unwrap();
        let keys = || -> Vec<String> {
            LearnedStore::load(&path, DEFAULT_PROFILE).unwrap().entries().into_iter().map(|e| e.host).collect()
        };

        assert_eq!(learned(&ctx, args(None, false, None)).unwrap(), 0);
        let one_rule = LearnedArgs { rule: Some("rules[1]".into()), ..args(Some("a.example"), false, None) };
        assert_eq!(learned(&ctx, one_rule).unwrap(), 0);
        assert_eq!(keys(), ["a.example", "a.example#discord", "b.example#discord"]);
        assert_eq!(learned(&ctx, args(Some("A.example"), false, None)).unwrap(), 0);
        assert_eq!(keys(), ["b.example#discord"]);
        assert_eq!(learned(&ctx, args(Some("b.example#discord"), false, None)).unwrap(), 0);
        assert!(keys().is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn state_file_without_a_daemon() {
        let home = temp_home("learned");
        let ctx = test_ctx(&home, &unique_pipe());
        let path = ctx.paths.learned_file();
        let mut store = LearnedStore::load(&path, DEFAULT_PROFILE).unwrap();
        for host in ["a.example", "b.example"] {
            store.upsert(LearnedEntry {
                host: host.into(),
                level: 1,
                auto_listed: false,
                successes: 1,
                failures: 0,
                last_success: Some(1),
                last_failure: None,
                updated: 1,
                strategy: Some(LearnedStrategy { chain: RuleKind::Tls, text: "split(1)".into() }),
            });
        }
        store.save().unwrap();

        assert_eq!(learned(&ctx, args(None, false, None)).unwrap(), 0);
        assert_eq!(learned(&ctx, args(Some("https://A.example/"), false, None)).unwrap(), 0);
        assert_eq!(LearnedStore::load(&path, DEFAULT_PROFILE).unwrap().len(), 1);
        assert_eq!(learned(&ctx, args(None, true, None)).unwrap(), 0);
        assert!(LearnedStore::load(&path, DEFAULT_PROFILE).unwrap().is_empty());
        assert!(learned(&ctx, args(None, false, Some("no-such-profile"))).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn running_daemon_owns_its_profile() {
        let pipe = unique_pipe();
        let home = temp_home("learned-ipc");
        let ctx = test_ctx(&home, &pipe);
        let fake = FakeBackend::new();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let _server = ControlServer::bind(&pipe, fake.clone(), stop_tx).unwrap();

        assert_eq!(learned(&ctx, args(None, false, None)).unwrap(), 0);
        assert_eq!(learned(&ctx, args(Some("a.example"), false, Some("default"))).unwrap(), 0);
        assert_eq!(fake.learned().len(), 1);
        // Another profile while the daemon runs: reading is fine, editing not.
        assert_eq!(learned(&ctx, args(None, false, Some("turkey"))).unwrap(), 0);
        assert!(learned(&ctx, args(None, true, Some("turkey"))).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }
}

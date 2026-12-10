//! `fastdpi plugin list|new|enable|disable|test`.

use crate::cli::PluginCommand;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ui::{self, Tone};
use anyhow::Context as _;
use fastdpi_plugin::{ConnectionEvent, Decision, PluginHost, PluginInfo, PluginLimits, is_valid_plugin_name};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub fn dispatch(ctx: &Ctx, command: PluginCommand) -> anyhow::Result<u8> {
    match command {
        PluginCommand::List => list(ctx),
        PluginCommand::New { name } => new(ctx, &name),
        PluginCommand::Enable { name, profile } => set_enabled(ctx, &name, profile.as_deref(), true),
        PluginCommand::Disable { name, profile } => set_enabled(ctx, &name, profile.as_deref(), false),
        PluginCommand::Test { name } => test(ctx, &name),
    }
}

fn check_name(name: &str) -> anyhow::Result<()> {
    if is_valid_plugin_name(name) {
        Ok(())
    } else {
        Err(Failure::usage(format!("invalid plugin name '{name}' ({})", fastdpi_config::NAME_RULE)).into())
    }
}

/// `*.lua` files of the plugins folder, sorted, listed through `paths`
/// ([`Ctx::read_paths`]: with administrator rights, never through a link).
fn plugin_files(paths: &fastdpi_config::Paths) -> Vec<PathBuf> {
    paths.list_files(&paths.plugins_dir(), "lua")
}

#[derive(Serialize)]
struct PluginRow {
    file: PathBuf,
    name: String,
    version: String,
    description: String,
    author: String,
    hooks: Vec<&'static str>,
    enabled_in: Vec<String>,
    error: Option<String>,
}

fn hooks(info: &PluginInfo) -> Vec<&'static str> {
    let mut hooks = Vec::new();
    if info.has_on_connection {
        hooks.push("on_connection");
    }
    if info.has_on_result {
        hooks.push("on_result");
    }
    hooks
}

fn list(ctx: &Ctx) -> anyhow::Result<u8> {
    let dir = ctx.paths.plugins_dir();
    // Which profiles enable which plugin.
    let store = ctx.store();
    let profiles: Vec<fastdpi_config::Profile> =
        store.list().into_iter().filter(|e| e.error.is_none()).filter_map(|e| store.load(&e.name).ok()).collect();
    let paths = ctx.read_paths();
    let rows: Vec<PluginRow> = plugin_files(&paths)
        .into_iter()
        .map(|file| {
            let stem = file.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let enabled_in =
                profiles.iter().filter(|p| p.plugins.enabled.contains(&stem)).map(|p| p.name.clone()).collect();
            match fastdpi_plugin::inspect_file_with(&file, &|path| paths.read_file(path)) {
                Ok(info) => PluginRow {
                    hooks: hooks(&info),
                    name: info.name,
                    version: info.version,
                    description: info.description,
                    author: info.author,
                    enabled_in,
                    error: None,
                    file,
                },
                Err(e) => PluginRow {
                    name: stem,
                    version: String::new(),
                    description: String::new(),
                    author: String::new(),
                    hooks: Vec::new(),
                    enabled_in,
                    error: Some(e.to_string()),
                    file,
                },
            }
        })
        .collect();
    if ctx.json() {
        ui::print_json(&rows)?;
        return Ok(0);
    }
    if rows.is_empty() {
        ui::note(format!("no plugins in {}", dir.display()));
        ui::tip("create one with `fastdpi plugin new NAME`");
        return Ok(0);
    }
    let mut table = ui::table(["Plugin", "Version", "Hooks", "Enabled in", "Description"]);
    for row in &rows {
        let description = match &row.error {
            Some(error) => ui::cell(error, Tone::Bad),
            None => ui::cell(&row.description, Tone::Plain),
        };
        let enabled = if row.enabled_in.is_empty() {
            ui::cell("-", Tone::Dim)
        } else {
            ui::cell(row.enabled_in.join(", "), Tone::Ok)
        };
        table.add_row(vec![
            ui::cell(&row.name, if row.error.is_some() { Tone::Bad } else { Tone::Plain }),
            ui::cell(&row.version, Tone::Dim),
            ui::cell(row.hooks.join(", "), Tone::Plain),
            enabled,
            description,
        ]);
    }
    println!("{table}");
    ui::tip(format!("plugins live in {}", dir.display()));
    Ok(0)
}

fn new(ctx: &Ctx, name: &str) -> anyhow::Result<u8> {
    check_name(name)?;
    let path = ctx.paths.plugin_file(name);
    ctx.prepare_for_changes()?;
    ctx.paths.check_no_links(&path)?;
    // Never overwrites an existing plugin, nor follows a link.
    match ctx.writable_root()?.create(&path, fastdpi_plugin::template(name).as_bytes()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Failure::new(format!("plugin '{name}' already exists at {}", path.display()))
                .hint(format!("test it with `fastdpi plugin test {name}`"))
                .into());
        }
        Err(e) => return Err(anyhow::Error::from(e).context(format!("cannot write {}", path.display()))),
    }
    if ctx.json() {
        ui::print_json(&serde_json::json!({ "name": name, "path": path }))?;
        return Ok(0);
    }
    ui::success(format!("created plugin {} at {}", ui::out().bold(name), path.display()));
    ui::tip(format!("try it with `fastdpi plugin test {name}`, then `fastdpi plugin enable {name}`"));
    Ok(0)
}

fn set_enabled(ctx: &Ctx, name: &str, profile: Option<&str>, enable: bool) -> anyhow::Result<u8> {
    check_name(name)?;
    let target = ctx.profile_or_next(profile)?;
    let store = ctx.store();
    super::require_profile(&store, &target)?;
    let paths = ctx.read_paths();
    let file = ctx.paths.profile_file(&target);
    if !paths.file_exists(&file) {
        // Only a built-in remains.
        return Err(Failure::new(format!("'{target}' is a built-in profile and cannot be changed"))
            .hint(format!(
                "make your own copy and use that: `fastdpi profile new my-{target} --from {target}`, then \
                 `fastdpi plugin {} {name} -p my-{target}`",
                if enable { "enable" } else { "disable" }
            ))
            .into());
    }
    if enable && !paths.file_exists(&ctx.paths.plugin_file(name)) {
        return Err(Failure::new(format!("plugin '{name}' not found in {}", ctx.paths.plugins_dir().display()))
            .hint(format!("create it with `fastdpi plugin new {name}`"))
            .into());
    }

    // Start from the resolved list: the file may inherit it from its base.
    let resolved = store.load(&target)?;
    let mut enabled = resolved.plugins.enabled.clone();
    let present = enabled.iter().any(|p| p == name);
    match (enable, present) {
        (true, true) => {
            ui::note(format!("plugin {name} is already enabled in {target}"));
            return Ok(0);
        }
        (false, false) => {
            ui::note(format!("plugin {name} is not enabled in {target}"));
            return Ok(0);
        }
        (true, false) => enabled.push(name.to_string()),
        (false, true) => enabled.retain(|p| p != name),
    }

    ctx.prepare_for_changes()?;
    // Read as this process reads the data directory, now that it is secured.
    let original = ctx
        .read_paths()
        .read_file(&file)
        .and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "stream did not contain valid UTF-8"))
        })
        .with_context(|| format!("cannot read {}", file.display()))?;
    let updated = set_plugins_enabled(&original, &enabled)
        .map_err(|e| Failure::new(format!("cannot update {}: {e}", file.display())))?;
    let data = ctx.writable_root()?;
    write_atomic(&data, &file, &updated)?;
    // Keep the file only if the profile still loads.
    if let Err(e) = store.load(&target) {
        write_atomic(&data, &file, &original)?;
        return Err(Failure::new(format!("the change would break profile '{target}': {e}")).into());
    }
    let verb = if enable { "enabled" } else { "disabled" };
    ui::success(format!("{verb} plugin {} in profile {target}", ui::out().bold(name)));
    ui::tip("a running engine picks this up with `fastdpi reload` (if it uses this profile)");
    Ok(0)
}

/// Sets `[plugins] enabled = [...]` in a profile's own TOML text, keeping
/// everything else (comments included) when the change can be made in
/// place; the result is verified by parsing, and the document is
/// re-serialized as a last resort.
pub fn set_plugins_enabled(text: &str, enabled: &[String]) -> Result<String, String> {
    let original: toml::Table = toml::from_str(text).map_err(|e| e.message().to_string())?;
    let mut expected = original.clone();
    let array = toml::Value::Array(enabled.iter().cloned().map(toml::Value::String).collect());
    match expected.entry("plugins").or_insert_with(|| toml::Value::Table(toml::Table::new())) {
        toml::Value::Table(plugins) => {
            plugins.insert("enabled".into(), array.clone());
        }
        _ => return Err("'plugins' is not a table".into()),
    }
    let line = format!("enabled = {array}");
    let candidate = if original.contains_key("plugins") {
        edit_in_place(text, &line)
    } else {
        let mut out = text.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("\n[plugins]\n{line}\n"));
        Some(out)
    };
    if let Some(candidate) = candidate
        && toml::from_str::<toml::Table>(&candidate).is_ok_and(|parsed| parsed == expected)
    {
        return Ok(candidate);
    }
    toml::to_string_pretty(&expected).map_err(|e| e.to_string())
}

/// Replaces (or adds) the `enabled` line of a `[plugins]` section.
fn edit_in_place(text: &str, line: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let header = lines.iter().position(|l| l.trim() == "[plugins]")?;
    let end = lines[header + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with('['))
        .map_or(lines.len(), |i| header + 1 + i);
    let existing = (header + 1..end).find(|&i| {
        let l = lines[i].trim_start();
        l.strip_prefix("enabled").is_some_and(|rest| rest.trim_start().starts_with('='))
    });
    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    match existing {
        // Only single-line arrays are replaced in place.
        Some(i) if lines[i].matches('[').count() == lines[i].matches(']').count() => out[i] = line.to_string(),
        Some(_) => return None,
        None => out.insert(header + 1, line.to_string()),
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Some(joined)
}

/// Replaces `path` with `text`, atomically and without following links
/// ([`fastdpi_sys::datadir::DataRoot::write`]).
fn write_atomic(data: &fastdpi_sys::datadir::DataRoot, path: &Path, text: &str) -> anyhow::Result<()> {
    data.write(path, text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))
}

fn test(ctx: &Ctx, name: &str) -> anyhow::Result<u8> {
    check_name(name)?;
    let dir = ctx.paths.plugins_dir();
    let paths = ctx.read_paths();
    if !paths.file_exists(&ctx.paths.plugin_file(name)) {
        return Err(Failure::new(format!("plugin '{name}' not found in {}", dir.display()))
            .hint(format!("create it with `fastdpi plugin new {name}`"))
            .into());
    }
    // Settings and the strategy fastdpi would use come from the profile
    // `fastdpi on` starts, when it loads.
    let profile = ctx.next_profile().ok().and_then(|n| ctx.store().load(&n.name).ok());
    let settings =
        profile.as_ref().and_then(|p| p.plugins.settings.get(name)).and_then(|v| serde_json::to_value(v).ok());
    let strategy = profile.as_ref().map(|p| p.tls.strategy.as_str().to_string());

    let mut host = PluginHost::new(PluginLimits::default());
    let read = |path: &Path| paths.read_file(path);
    let infos = host.load_named_with(&dir, &[name.to_string()], &|_| settings.clone(), &read).map_err(|e| {
        Failure::new(format!("plugin failed to load: {e}"))
            .hint(format!("fix {}", ctx.paths.plugin_file(name).display()))
    })?;
    let info = infos.into_iter().next().context("plugin host returned no plugin")?;

    let sample = ConnectionEvent {
        protocol: "tls",
        host: Some("discord.com"),
        app: Some("Discord.exe"),
        pid: Some(4242),
        remote_ip: std::net::IpAddr::from([162, 159, 135, 232]),
        remote_port: 443,
        local_port: 50123,
        strategy: strategy.as_deref(),
        level: 0,
        payload_len: 517,
    };
    // A hook that fails gets the default decision in the engine, so the
    // error is asked for explicitly rather than read from that default.
    let (decision, hook_error) = match info.has_on_connection.then(|| host.try_on_connection(&sample)) {
        None => (None, None),
        Some(Ok(decision)) => (Some(decision), None),
        Some(Err(error)) => (None, Some(error)),
    };
    let active = host.plugins().first().is_some_and(|p| p.active);
    let decision_text = match (&decision, &hook_error) {
        (_, Some(_)) => "error (fastdpi keeps its own decision)".to_string(),
        (None, None) => "no on_connection hook".to_string(),
        (Some(Decision::Default), _) => "default (keep fastdpi's decision)".to_string(),
        (Some(Decision::Pass), _) => "pass (leave the connection alone)".to_string(),
        (Some(Decision::Drop), _) => "drop".to_string(),
        (Some(Decision::Strategy(s)), _) => format!("strategy {s}"),
    };
    // A strategy returned by a plugin must parse, or the engine ignores it.
    let strategy_error = match &decision {
        Some(Decision::Strategy(s)) => s.parse::<fastdpi_desync::Strategy>().err().map(|e| e.to_string()),
        _ => None,
    };
    let passed = active && hook_error.is_none() && strategy_error.is_none();

    if ctx.json() {
        ui::print_json(&serde_json::json!({
            "name": info.name,
            "version": info.version,
            "description": info.description,
            "author": info.author,
            "hooks": hooks(&info),
            "sample": { "protocol": "tls", "host": "discord.com", "app": "Discord.exe", "strategy": strategy },
            "decision": decision_text,
            "error": hook_error,
            "strategy_error": strategy_error,
            "active": active,
        }))?;
        return Ok(if passed { 0 } else { crate::error::EXIT_ERROR });
    }
    let p = ui::out();
    ui::success(format!("plugin {} {} loaded", p.bold(&info.name), info.version));
    let row = |label: &str, value: &str| println!("  {}  {value}", p.dim(format!("{label:<12}")));
    if !info.description.is_empty() {
        row("description", &info.description);
    }
    if !info.author.is_empty() {
        row("author", &info.author);
    }
    let hook_list = hooks(&info);
    row("hooks", &if hook_list.is_empty() { "none".to_string() } else { hook_list.join(", ") });
    if info.name != name {
        println!("{} the file declares the name '{}' (expected '{name}')", p.mark(Tone::Warn), info.name);
    }
    println!();
    println!("Sample TLS connection to {} from Discord.exe:", p.bold("discord.com"));
    row("decision", &decision_text);
    if let Some(error) = &hook_error {
        println!("{} on_connection failed: {error}", p.mark(Tone::Bad));
        return Err(Failure::new("the plugin's on_connection hook failed")
            .hint(format!("fix {}", ctx.paths.plugin_file(name).display()))
            .into());
    }
    if let Some(error) = &strategy_error {
        println!("{} the returned strategy does not parse: {error}", p.mark(Tone::Bad));
        return Err(Failure::new("the plugin returned an invalid strategy").into());
    }
    if !active {
        return Err(Failure::new("the plugin was disabled after errors (see the log lines above)").into());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Profiles name plugins the engine then loads: both crates must agree
    /// on what a plugin name is, device names included.
    #[test]
    fn plugin_and_profile_names_follow_one_rule() {
        for name in [
            "a",
            "mine",
            "youtube-boost",
            "con",
            "NUL",
            "Aux",
            "prn",
            "com1",
            "LPT9",
            "com0",
            "com10",
            "console",
            "lpt",
            "has space",
            "dot.name",
            "",
        ] {
            assert_eq!(is_valid_plugin_name(name), fastdpi_config::is_valid_name(name), "{name}");
        }
        let err = check_name("nul").unwrap_err();
        assert!(crate::error::report(&err).message.contains("device name"));
    }

    #[test]
    fn appends_a_plugins_table_keeping_comments() {
        let text = "# my profile\nextends = \"default\"\n\n# [tls]\n# strategy = \"x\"\n";
        let out = set_plugins_enabled(text, &names(&["a"])).unwrap();
        assert!(out.starts_with(text), "{out}");
        assert!(out.ends_with("[plugins]\nenabled = [\"a\"]\n"), "{out}");
    }

    #[test]
    fn replaces_the_enabled_line_in_place() {
        let text =
            "extends = \"default\" # base\n[plugins]\n# keep me\nenabled = [\"a\"]\n\n[plugins.settings.a]\nx = 1\n";
        let out = set_plugins_enabled(text, &names(&["a", "b"])).unwrap();
        assert!(out.contains("# keep me\nenabled = [\"a\", \"b\"]\n"), "{out}");
        assert!(out.contains("extends = \"default\" # base"));
        assert!(out.contains("[plugins.settings.a]\nx = 1"));

        let text = "[plugins]\n[plugins.settings.a]\nx = 1\n";
        let out = set_plugins_enabled(text, &names(&["a"])).unwrap();
        assert_eq!(out, "[plugins]\nenabled = [\"a\"]\n[plugins.settings.a]\nx = 1\n");
    }

    #[test]
    fn falls_back_to_reserializing() {
        // Inline table: no `[plugins]` header to edit.
        let text = "extends = \"default\"\nplugins = { enabled = [\"a\"] }\n";
        let out = set_plugins_enabled(text, &names(&[])).unwrap();
        let parsed: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(parsed["plugins"]["enabled"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["extends"].as_str(), Some("default"));

        // Multi-line array.
        let text = "[plugins]\nenabled = [\n  \"a\",\n]\n";
        let out = set_plugins_enabled(text, &names(&["a", "b"])).unwrap();
        let parsed: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(parsed["plugins"]["enabled"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rejects_broken_toml() {
        assert!(set_plugins_enabled("this is = = not toml", &names(&["a"])).is_err());
    }

    /// The names in `dir`, sorted.
    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn new_enable_and_disable_write_the_data_directory() {
        let home = crate::server::tests::temp_home("plugin-writes");
        let ctx = crate::server::tests::test_ctx(&home, "unused");
        assert_eq!(new(&ctx, "mine").unwrap(), 0);
        let err = new(&ctx, "mine").unwrap_err();
        assert!(crate::error::report(&err).message.contains("already exists"), "{err:#}");
        ctx.store().create("work", "minimal", "").unwrap();
        assert_eq!(set_enabled(&ctx, "mine", Some("work"), true).unwrap(), 0);
        assert_eq!(ctx.store().load("work").unwrap().plugins.enabled, ["mine"]);
        assert_eq!(set_enabled(&ctx, "mine", Some("work"), false).unwrap(), 0);
        assert!(ctx.store().load("work").unwrap().plugins.enabled.is_empty());
        assert_eq!(listing(&ctx.paths.profiles_dir()), ["work.toml"], "no temporary file is left");
        assert_eq!(listing(&ctx.paths.plugins_dir()), ["mine.lua"]);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(windows)]
    #[test]
    fn plugins_are_never_written_through_a_link() {
        let home = crate::server::tests::temp_home("plugin-link");
        let elsewhere = home.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let ctx = crate::server::tests::test_ctx(&home.join("fastdpi"), "unused");
        std::fs::create_dir_all(&ctx.paths.root).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(ctx.paths.plugins_dir())
            .arg(&elsewhere)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(new(&ctx, "mine").is_err());
        assert!(listing(&elsewhere).is_empty(), "nothing was created through the junction");
        let _ = std::fs::remove_dir(ctx.paths.plugins_dir());
        let _ = std::fs::remove_dir_all(&home);
    }
}

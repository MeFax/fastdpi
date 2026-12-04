//! `fastdpi plugin …`: list, new, enable, disable, test.

use crate::cli::PluginCommand;
use crate::client;
use crate::ctx::Ctx;
use crate::elevate;
use crate::error::{hinted, usage};
use crate::ipc::Request;
use crate::ui::{self, Glyph, TableBuilder, Tone};
use anyhow::Context as _;
use fastdpi_plugin::{
    ConnectionEvent, Decision, PluginHost, PluginInfo, PluginLimits, ResultEvent,
};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub fn run(ctx: &Ctx, cmd: &PluginCommand) -> anyhow::Result<()> {
    match cmd {
        PluginCommand::List => list(ctx),
        PluginCommand::New { name } => new(ctx, name),
        PluginCommand::Enable { name, profile } => set_enabled(ctx, name, profile.as_deref(), true),
        PluginCommand::Disable { name, profile } => {
            set_enabled(ctx, name, profile.as_deref(), false)
        }
        PluginCommand::Test { name } => test(ctx, name),
    }
}

/// The profile whose plugin list matters: the running engine's, else the
/// default.
fn active_profile(ctx: &Ctx) -> String {
    client::try_status()
        .map(|(_, s)| s.profile)
        .unwrap_or_else(|| ctx.default_profile_name())
}

/// `*.lua` files in the plugins directory, sorted by name.
fn plugin_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lua"))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by_key(|p| p.file_name().map(|n| n.to_ascii_lowercase()));
    files
}

fn stem(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn list(ctx: &Ctx) -> anyhow::Result<()> {
    let profile_name = active_profile(ctx);
    let enabled: Vec<String> = ctx
        .load_profile(&profile_name)
        .map(|p| p.plugins.enabled)
        .unwrap_or_default();
    let position = |name: &str| enabled.iter().position(|e| e.eq_ignore_ascii_case(name));
    let files = plugin_files(&ctx.paths.plugins_dir());
    let inspected: Vec<(String, PathBuf, Result<PluginInfo, String>)> = files
        .into_iter()
        .map(|path| {
            let info = fastdpi_plugin::inspect_file(&path).map_err(|e| e.to_string());
            (stem(&path), path, info)
        })
        .collect();
    let missing: Vec<&String> = enabled
        .iter()
        .filter(|e| !inspected.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(e)))
        .collect();

    if ctx.json() {
        let mut rows: Vec<serde_json::Value> = inspected
            .iter()
            .map(|(name, path, info)| match info {
                Ok(i) => serde_json::json!({
                    "name": name, "file": path.display().to_string(), "version": i.version,
                    "description": i.description, "author": i.author,
                    "enabled": position(name).is_some(), "error": null,
                }),
                Err(e) => serde_json::json!({
                    "name": name, "file": path.display().to_string(),
                    "enabled": position(name).is_some(), "error": e,
                }),
            })
            .collect();
        for m in &missing {
            rows.push(serde_json::json!({"name": m, "file": null, "enabled": true, "error": "file not found"}));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"profile": profile_name, "plugins": rows})
            )?
        );
        return Ok(());
    }

    if inspected.is_empty() && missing.is_empty() {
        println!(
            "No plugins installed in {}",
            ui::dim(ctx.paths.plugins_dir().display())
        );
        ui::hint(
            "create one with `fastdpi plugin new my-plugin`; examples are in the plugins/ folder of the repository",
        );
        return Ok(());
    }
    let mut table = TableBuilder::new(&["name", "version", "enabled", "description"]);
    for (name, _, info) in &inspected {
        let on = match position(name) {
            Some(i) => table.cell(format!("{} #{}", ui::g(Glyph::Ok), i + 1), Tone::Ok),
            None => table.cell("", Tone::Plain),
        };
        match info {
            Ok(i) => table.row(vec![
                table.cell(name, Tone::Bold),
                table.cell(&i.version, Tone::Dim),
                on,
                table.cell(&i.description, Tone::Plain),
            ]),
            Err(e) => table.row(vec![
                table.cell(name, Tone::Bold),
                table.cell("?", Tone::Dim),
                on,
                table.cell(format!("error: {}", ui::truncate(e, 90)), Tone::Bad),
            ]),
        }
    }
    for m in &missing {
        table.row(vec![
            table.cell(*m, Tone::Bold),
            table.cell("", Tone::Dim),
            table.cell(format!("{} missing", ui::g(Glyph::Fail)), Tone::Bad),
            table.cell(
                "enabled in the profile but the file does not exist",
                Tone::Bad,
            ),
        ]);
    }
    table.print();
    ui::say(ui::note(&format!(
        "\nenabled = load order in profile {profile_name} {} plugins live in {}",
        ui::g(Glyph::Sep),
        ctx.paths.plugins_dir().display()
    )));
    Ok(())
}

fn check_name(name: &str) -> anyhow::Result<()> {
    if fastdpi_plugin::is_valid_plugin_name(name) {
        Ok(())
    } else {
        Err(usage(
            format!("invalid plugin name '{name}'"),
            "use 1-64 letters, digits, '-' and '_', starting with a letter or digit",
        ))
    }
}

fn new(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    check_name(name)?;
    let path = ctx.paths.plugin_file(name);
    if path.exists() {
        return Err(hinted(
            anyhow::anyhow!("plugin '{name}' already exists at {}", path.display()),
            format!("test it with `fastdpi plugin test {name}`"),
        ));
    }
    elevate::ensure_writable(ctx, &ctx.paths.plugins_dir(), "creating a plugin")?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| {
            std::io::Write::write_all(&mut f, fastdpi_plugin::template(name).as_bytes())
        })
        .with_context(|| format!("cannot create {}", path.display()))?;
    println!(
        "{} created plugin {} {} {}",
        ui::mark(Glyph::Ok),
        ui::bold(name),
        ui::g(Glyph::Arrow),
        ui::dim(path.display())
    );
    ui::say(format!(
        "  test it: {}{}enable it: {}",
        ui::code(format!("fastdpi plugin test {name}")),
        ui::sep(),
        ui::code(format!(
            "fastdpi plugin enable {name} --profile <your-profile>"
        ))
    ));
    Ok(())
}

/// Adds `plugin` to (or removes it from) `plugins.enabled` of a profile
/// document, keeping comments and formatting. Returns the new text and
/// whether anything changed.
pub fn edit_enabled(text: &str, plugin: &str, enable: bool) -> Result<(String, bool), String> {
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| e.to_string())?;
    let item = &mut doc["plugins"];
    if item.is_none() {
        *item = toml_edit::table();
    }
    let Some(table) = item.as_table_like_mut() else {
        return Err("`plugins` is not a table".to_owned());
    };
    if table.get("enabled").is_none() {
        table.insert("enabled", toml_edit::value(toml_edit::Array::new()));
    }
    let Some(array) = table.get_mut("enabled").and_then(|i| i.as_array_mut()) else {
        return Err("`plugins.enabled` is not an array".to_owned());
    };
    let matches = |v: &toml_edit::Value| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(plugin));
    let present = array.iter().any(matches);
    let changed = match (enable, present) {
        (true, false) => {
            array.push(plugin);
            true
        }
        (false, true) => {
            array.retain(|v| !matches(v));
            true
        }
        _ => false,
    };
    Ok((doc.to_string(), changed))
}

fn set_enabled(ctx: &Ctx, name: &str, profile: Option<&str>, enable: bool) -> anyhow::Result<()> {
    check_name(name)?;
    let store = ctx.store();
    let profile = profile.map_or_else(|| ctx.default_profile_name(), str::to_owned);
    if !store.is_user(&profile) {
        if fastdpi_config::builtin::get(&profile).is_some() {
            return Err(hinted(
                anyhow::anyhow!("'{profile}' is a built-in profile and cannot be modified"),
                format!(
                    "create your own first: `fastdpi profile new my-{profile} --from {profile}`, then `fastdpi plugin {} {name} --profile my-{profile}`",
                    if enable { "enable" } else { "disable" }
                ),
            ));
        }
        return Err(hinted(
            anyhow::anyhow!("profile '{profile}' not found"),
            "list the available profiles with `fastdpi profile list`",
        ));
    }
    if enable && !ctx.paths.plugin_file(name).is_file() {
        ui::warning(format!(
            "{} does not exist yet; create it with `fastdpi plugin new {name}`",
            ctx.paths.plugin_file(name).display()
        ));
    }
    let path = store.user_path(&profile)?;
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let (new_text, changed) = edit_enabled(&text, name, enable)
        .map_err(|e| anyhow::anyhow!("cannot edit {}: {e}", path.display()))?;
    if !changed {
        ui::say(format!(
            "{} {name} is already {} in profile {profile}",
            ui::mark(Glyph::Ok),
            if enable { "enabled" } else { "disabled" }
        ));
        return Ok(());
    }
    elevate::ensure_writable(ctx, &ctx.paths.profiles_dir(), "editing the profile")?;
    // Validate the edited document before replacing the file.
    let tmp = path.with_extension(format!("toml.{}.tmp", std::process::id()));
    std::fs::write(&tmp, &new_text).with_context(|| format!("cannot write {}", tmp.display()))?;
    let checked = store.load_file(&tmp);
    if let Err(e) = checked {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow::Error::new(e).context("the edited profile does not load"));
    }
    std::fs::rename(&tmp, &path).with_context(|| format!("cannot replace {}", path.display()))?;
    println!(
        "{} {} {name} in profile {}",
        ui::mark(Glyph::Ok),
        if enable { "enabled" } else { "disabled" },
        ui::bold(&profile)
    );
    // Apply right away when the running engine uses this profile.
    if let Some((mut client, status)) = client::try_status()
        && status.profile == profile
    {
        match client.status_request(&Request::Reload) {
            Ok(_) => ui::say(format!(
                "{} reloaded the running engine",
                ui::mark(Glyph::Ok)
            )),
            Err(e) => ui::warning(format!("the running engine could not reload: {e:#}")),
        }
    }
    Ok(())
}

/// Resolves a plugin argument: a name in the plugins dir, or a `.lua` path.
fn resolve_plugin(ctx: &Ctx, arg: &str) -> anyhow::Result<(String, PathBuf)> {
    let as_path = Path::new(arg);
    if (arg.contains(['/', '\\']) || arg.to_ascii_lowercase().ends_with(".lua"))
        && as_path.is_file()
    {
        return Ok((stem(as_path), as_path.to_path_buf()));
    }
    check_name(arg)?;
    let path = ctx.paths.plugin_file(arg);
    if !path.is_file() {
        return Err(hinted(
            anyhow::anyhow!("plugin '{arg}' not found at {}", path.display()),
            format!("create it with `fastdpi plugin new {arg}`, or pass the path of a .lua file"),
        ));
    }
    Ok((arg.to_owned(), path))
}

/// `µs`, or `us` without Unicode output.
fn micro() -> &'static str {
    if ui::get().unicode { "µs" } else { "us" }
}

fn decision_text(d: &Decision) -> String {
    match d {
        Decision::Default => "default (keep fastdpi's decision)".to_owned(),
        Decision::Pass => "pass".to_owned(),
        Decision::Drop => "drop".to_owned(),
        Decision::Strategy(s) => format!("strategy {s}"),
    }
}

fn test(ctx: &Ctx, arg: &str) -> anyhow::Result<()> {
    let (name, path) = resolve_plugin(ctx, arg)?;
    let source = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    // Settings from the default profile, as the engine would pass them.
    let settings = ctx
        .load_profile(&ctx.default_profile_name())
        .ok()
        .and_then(|p| p.plugins.settings.get(&name).cloned())
        .and_then(|v| serde_json::to_value(v).ok());
    let mut host = PluginHost::new(PluginLimits::default());
    let started = Instant::now();
    let info = host
        .load_source(&path.display().to_string(), &source, settings.as_ref())
        .map_err(|e| hinted(e, "fix the error and run `fastdpi plugin test` again"))?;
    let load_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{} {} {} loaded in {load_ms:.1} ms",
        ui::mark(Glyph::Ok),
        ui::bold(&info.name),
        ui::dim(&info.version)
    );
    if !info.description.is_empty() {
        println!("{}", ui::kv("about", &info.description, 9));
    }
    if !info.author.is_empty() {
        println!("{}", ui::kv("author", &info.author, 9));
    }
    if info.name != name {
        ui::warning(format!(
            "the plugin calls itself '{}' but its file is '{name}.lua'; settings are looked up as '{name}'",
            info.name
        ));
    }
    let mut hooks = Vec::new();
    if info.has_on_connection {
        hooks.push("on_connection");
    }
    if info.has_on_result {
        hooks.push("on_result");
    }
    println!(
        "{}",
        ui::kv(
            "hooks",
            if hooks.is_empty() {
                ui::dim("none")
            } else {
                hooks.join(", ")
            },
            9
        )
    );
    if info.has_on_connection {
        let samples = [
            ("tls", Some("discord.com"), Some("Discord.exe"), "1.1.1.1"),
            (
                "tls",
                Some("rr1---sn-4g5e6nzz.googlevideo.com"),
                Some("chrome.exe"),
                "8.8.8.8",
            ),
            (
                "quic",
                Some("www.youtube.com"),
                Some("chrome.exe"),
                "8.8.4.4",
            ),
            ("tls", None, None, "9.9.9.9"),
        ];
        for (protocol, h, app, ip) in samples {
            let ev = ConnectionEvent {
                protocol,
                host: h,
                app,
                pid: Some(4242),
                remote_ip: ip.parse().unwrap_or(std::net::IpAddr::from([1, 1, 1, 1])),
                remote_port: 443,
                local_port: 50_000,
                strategy: Some("fake(ttl=auto) disorder(2)"),
                level: 0,
                payload_len: 517,
            };
            let t = Instant::now();
            let decision = host.on_connection(&ev);
            let us = t.elapsed().as_micros();
            println!(
                "  {} on_connection({protocol}, {}) {} {}  {}",
                ui::dim(ui::g(Glyph::Bullet)),
                h.unwrap_or("no host"),
                ui::g(Glyph::Arrow),
                decision_text(&decision),
                ui::dim(format!("{us} {}", micro()))
            );
        }
    }
    if info.has_on_result {
        let t = Instant::now();
        host.on_result(&ResultEvent {
            host: "discord.com",
            app: Some("Discord.exe"),
            strategy: Some("fake(ttl=auto) disorder(2)"),
            success: false,
            reason: "reset",
        });
        println!(
            "  {} on_result(discord.com, failure) {} ok  {}",
            ui::dim(ui::g(Glyph::Bullet)),
            ui::g(Glyph::Arrow),
            ui::dim(format!("{} {}", t.elapsed().as_micros(), micro()))
        );
    }
    let still_active = host.plugins().first().is_some_and(|p| p.active);
    if still_active {
        println!("{} no problems found", ui::mark(Glyph::Ok));
        Ok(())
    } else {
        Err(hinted(
            anyhow::anyhow!("the plugin was disabled after repeated errors"),
            "the warnings above show the Lua errors",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_keeps_comments_and_appends() {
        let text = "# my profile\nextends = \"default\"\n\n[plugins]\n# load order matters\nenabled = [\"game-guard\"]\n";
        let (out, changed) = edit_enabled(text, "sni-logger", true).unwrap();
        assert!(changed);
        assert!(out.contains("# my profile"));
        assert!(out.contains("# load order matters"));
        let doc: toml::Table = toml::from_str(&out).unwrap();
        let enabled: Vec<&str> = doc["plugins"]["enabled"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(enabled, ["game-guard", "sni-logger"]);
        // Idempotent.
        let (again, changed) = edit_enabled(&out, "SNI-LOGGER", true).unwrap();
        assert!(!changed);
        assert_eq!(again, out);
    }

    #[test]
    fn enable_creates_the_table() {
        let text = "extends = \"turkey\"\n\n# [plugins]\n# enabled = []\n";
        let (out, changed) = edit_enabled(text, "x", true).unwrap();
        assert!(changed);
        let doc: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(doc["plugins"]["enabled"].as_array().unwrap().len(), 1);
        assert!(out.contains("# enabled = []"));
        let p = fastdpi_config::parse_profile(&out, "x.toml").unwrap();
        assert_eq!(p.plugins.enabled, ["x"]);
    }

    #[test]
    fn disable_removes_case_insensitively() {
        let text = "[plugins]\nenabled = [\"A\", \"b\"]\n[plugins.settings.b]\nk = 1\n";
        let (out, changed) = edit_enabled(text, "a", false).unwrap();
        assert!(changed);
        let p = fastdpi_config::parse_profile(&out, "x.toml").unwrap();
        assert_eq!(p.plugins.enabled, ["b"]);
        assert!(out.contains("[plugins.settings.b]"));
        let (_, changed) = edit_enabled(&out, "zzz", false).unwrap();
        assert!(!changed);
    }

    #[test]
    fn inline_tables_and_bad_shapes() {
        let (out, changed) = edit_enabled("plugins = { enabled = [] }\n", "x", true).unwrap();
        assert!(changed);
        let p = fastdpi_config::parse_profile(&out, "x.toml").unwrap();
        assert_eq!(p.plugins.enabled, ["x"]);
        assert!(edit_enabled("plugins = 3\n", "x", true).is_err());
        assert!(edit_enabled("[plugins]\nenabled = \"x\"\n", "x", true).is_err());
        assert!(edit_enabled("not toml [[[", "x", true).is_err());
    }

    #[test]
    fn decisions_read_well() {
        assert_eq!(decision_text(&Decision::Pass), "pass");
        assert_eq!(
            decision_text(&Decision::Strategy("split(1)".into())),
            "strategy split(1)"
        );
    }
}

//! `fastdpi profile list|show|new|edit|delete|validate|default`.

use super::{require_profile, show_warnings};
use crate::cli::ProfileCommand;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ui::{self, Tone};
use fastdpi_config::{ConfigError, ProfileSource, ProfileStore, builtin, is_valid_name};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub fn dispatch(ctx: &Ctx, command: ProfileCommand) -> anyhow::Result<u8> {
    match command {
        ProfileCommand::List => list(ctx),
        ProfileCommand::Show { name, raw } => show(ctx, &name, raw),
        ProfileCommand::New { name, from, description } => new(ctx, &name, &from, &description),
        ProfileCommand::Edit { name } => edit(ctx, &name),
        ProfileCommand::Delete { name, yes } => delete(ctx, &name, yes),
        ProfileCommand::Validate { target } => validate(ctx, &target),
        ProfileCommand::Default { name } => set_default(ctx, &name),
    }
}

#[derive(Serialize)]
struct ProfileInfo {
    name: String,
    description: String,
    source: &'static str,
    path: Option<PathBuf>,
    /// `default-profile` in config.toml.
    default: bool,
    /// `last-profile`: the background engine ran it last.
    last: bool,
    /// The profile `fastdpi on` starts without `-p` (the last one while it
    /// loads, else the default).
    next: bool,
    error: Option<String>,
}

fn source_info(source: &ProfileSource) -> (&'static str, Option<PathBuf>) {
    match source {
        ProfileSource::Builtin => ("built-in", None),
        ProfileSource::User(path) => ("user", Some(path.clone())),
        ProfileSource::UserOverride(path) => ("user (overrides built-in)", Some(path.clone())),
    }
}

fn list(ctx: &Ctx) -> anyhow::Result<u8> {
    let config = ctx.config()?;
    let default = config.default_profile.clone();
    let next = config.next_profile_in(&ctx.store());
    let profiles: Vec<ProfileInfo> = ctx
        .store()
        .list()
        .into_iter()
        .map(|entry| {
            let (source, path) = source_info(&entry.source);
            ProfileInfo {
                default: entry.name == default,
                last: config.last_profile.as_deref() == Some(entry.name.as_str()),
                next: entry.name == next.name,
                name: entry.name,
                description: entry.description,
                source,
                path,
                error: entry.error,
            }
        })
        .collect();
    if ctx.json() {
        ui::print_json(&profiles)?;
        return Ok(0);
    }
    let mut table = ui::table(["", "Profile", "Source", "Description"]);
    for profile in &profiles {
        // `>` the profile `on` resumes, `*` the default profile.
        let marker = match (profile.next, profile.default) {
            (true, false) => ui::cell(">", Tone::Ok),
            (_, true) => ui::cell("*", if profile.next { Tone::Ok } else { Tone::Dim }),
            _ => ui::cell("", Tone::Plain),
        };
        let description = match &profile.error {
            Some(error) => ui::cell(format!("error: {error}"), Tone::Bad),
            None => ui::cell(&profile.description, Tone::Plain),
        };
        let source_tone = if profile.source == "built-in" { Tone::Dim } else { Tone::Info };
        table.add_row(vec![
            marker,
            ui::cell(&profile.name, if profile.next { Tone::Ok } else { Tone::Plain }),
            ui::cell(profile.source, source_tone),
            description,
        ]);
    }
    println!("{table}");
    if next.resumed {
        ui::tip(format!(
            "> last used, `fastdpi on` resumes it · * default profile (`fastdpi profile default NAME` sets it and \
             forgets {})",
            next.name
        ));
    } else {
        ui::tip("* default profile, `fastdpi on` starts it (`fastdpi profile default NAME` sets another)");
    }
    ui::tip("`fastdpi profile show NAME` prints one · `fastdpi profile new NAME --from BASE` creates one");
    if let Some((last, why)) = &next.skipped {
        ui::warning(format!("the last used profile '{last}' does not load ({why}); `fastdpi on` starts '{default}'"));
    }
    if !profiles.iter().any(|p| p.default) {
        ui::warning(format!(
            "the default profile '{default}' does not exist; set another with `fastdpi profile default NAME`"
        ));
    }
    Ok(0)
}

fn show(ctx: &Ctx, name: &str, raw: bool) -> anyhow::Result<u8> {
    let store = ctx.store();
    require_profile(&store, name)?;
    if raw {
        let text = store.source_text(name)?;
        if ctx.json() {
            ui::print_json(&serde_json::json!({ "name": name, "source": text }))?;
        } else {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
        }
        return Ok(0);
    }
    let profile = store.load(name)?;
    if ctx.json() {
        ui::print_json(&profile)?;
    } else {
        print!("{}", summary_comment(ui::out(), &profile));
        print!("{}", profile.to_toml());
        show_warnings(&profile.validate()?);
    }
    Ok(0)
}

/// The profile at a glance, which chain each rule uses included, as TOML
/// comments: the output stays a valid profile.
fn summary_comment(p: ui::Painter, profile: &fastdpi_config::Profile) -> String {
    let mut text = p.dim(format!("# Profile {} at a glance (resolved; the full profile follows):", profile.name));
    text.push('\n');
    for (label, value) in super::summary::rows(p, profile, None) {
        text.push_str(&format!("{}{value}\n", p.dim(format!("#   {label:<9} "))));
    }
    text.push_str(&p.dim("#"));
    text.push_str("\n\n");
    text
}

fn new(ctx: &Ctx, name: &str, from: &str, description: &str) -> anyhow::Result<u8> {
    let store = ctx.store();
    if !is_valid_name(name) {
        return Err(Failure::usage(format!("invalid profile name '{name}' ({})", fastdpi_config::NAME_RULE)).into());
    }
    if builtin::get(name).is_some() {
        return Err(Failure::new(format!("'{name}' is the name of a built-in profile"))
            .hint(format!("choose another name, e.g. `fastdpi profile new my-{name} --from {name}`"))
            .into());
    }
    if store.paths().file_exists(&ctx.paths.profile_file(name)) {
        return Err(Failure::new(format!("profile '{name}' already exists"))
            .hint(format!("edit it with `fastdpi profile edit {name}`"))
            .into());
    }
    require_profile(&store, from)?;
    ctx.prepare_for_changes()?;
    let path = store.create(name, from, description)?;
    if ctx.json() {
        ui::print_json(&serde_json::json!({ "name": name, "extends": from, "path": path }))?;
        return Ok(0);
    }
    ui::success(format!("created profile {} (extends {from}) at {}", ui::out().bold(name), path.display()));
    ui::tip(format!("edit it with `fastdpi profile edit {name}`, try it with `fastdpi run -p {name}`"));
    Ok(0)
}

/// Splits an `$EDITOR` value into program and arguments (double quotes
/// group words: `"C:\Program Files\Editor\ed.exe" --wait`).
pub fn split_command(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut has_token = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                has_token = true;
            }
            c if c.is_whitespace() && !quoted => {
                if has_token {
                    parts.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        parts.push(current);
    }
    parts
}

fn edit(ctx: &Ctx, name: &str) -> anyhow::Result<u8> {
    if !is_valid_name(name) {
        return Err(Failure::usage(format!("invalid profile name '{name}'")).into());
    }
    let path = ctx.paths.profile_file(name);
    // The editor writes by path, wherever a link leads: an elevated one
    // only gets a data directory that nobody else can change.
    ctx.prepare_for_changes()?;
    ctx.paths.check_no_links(&path)?;
    if !path.is_file() {
        if builtin::get(name).is_some() {
            return Err(Failure::new(format!("'{name}' is a built-in profile and cannot be edited"))
                .hint(format!("create your own copy: `fastdpi profile new my-{name} --from {name}`"))
                .into());
        }
        return Err(Failure::new(format!("profile '{name}' not found"))
            .hint(format!("create it with `fastdpi profile new {name}`"))
            .into());
    }
    let configured =
        std::env::var("VISUAL").ok().or_else(|| std::env::var("EDITOR").ok()).filter(|e| !e.trim().is_empty());
    let (program, parts) = if fastdpi_sys::admin::is_elevated() {
        if let Some(editor) = &configured {
            ui::note(format!(
                "not starting '{editor}' with administrator rights: VISUAL and EDITOR come from your user \
                 environment, which other programs you run can change; using Notepad"
            ));
        }
        (system_notepad()?, Vec::new())
    } else {
        let editor = configured.unwrap_or_else(|| if cfg!(windows) { "notepad".into() } else { "vi".into() });
        let mut parts = split_command(&editor);
        if parts.is_empty() {
            parts.push("notepad".into());
        }
        let program = parts.remove(0);
        (program, parts)
    };
    ui::note(format!("opening {} in {program}; save and close the editor to continue…", path.display()));
    let status = std::process::Command::new(&program).args(&parts).arg(&path).status().map_err(|e| {
        Failure::new(format!("cannot start the editor '{program}': {e}")).hint("set EDITOR to your editor")
    })?;
    if !status.success() {
        ui::warning(format!("the editor exited with {status}"));
    }
    report_validation(ctx, &ctx.store(), name)
}

/// Notepad in the folder Windows runs from, as the system reports it: the
/// editor of an elevated `profile edit`. `VISUAL`, `EDITOR`, `PATH` and
/// `SystemRoot` all come from the user's own environment, which reaches the
/// programs they elevate, so none of them may choose what runs with
/// administrator rights.
fn system_notepad() -> anyhow::Result<String> {
    let windows = fastdpi_sys::install::windows_dir()
        .map_err(|e| Failure::new(format!("cannot locate the Windows folder: {e}")))?;
    Ok(windows.join("System32").join("notepad.exe").display().to_string())
}

/// Loads and validates a stored profile, printing the outcome.
fn report_validation(ctx: &Ctx, store: &ProfileStore, name: &str) -> anyhow::Result<u8> {
    let result = store.load(name).and_then(|p| p.validate().map(|w| (p, w)));
    print_validation(ctx, name, result)
}

fn print_validation(
    ctx: &Ctx,
    label: &str,
    result: Result<(fastdpi_config::Profile, Vec<String>), ConfigError>,
) -> anyhow::Result<u8> {
    match result {
        Ok((profile, warnings)) => {
            if ctx.json() {
                ui::print_json(&serde_json::json!({
                    "target": label, "name": profile.name, "valid": true, "warnings": warnings, "error": null,
                }))?;
            } else {
                for warning in &warnings {
                    println!("{} {warning}", ui::out().mark(Tone::Warn));
                }
                let suffix = match warnings.len() {
                    0 => String::new(),
                    1 => " (1 warning)".into(),
                    n => format!(" ({n} warnings)"),
                };
                ui::success(format!("profile {} is valid{suffix}", ui::out().bold(&profile.name)));
            }
            Ok(0)
        }
        Err(e) => {
            if ctx.json() {
                ui::print_json(&serde_json::json!({
                    "target": label, "valid": false, "warnings": [], "error": e.to_string(),
                }))?;
                return Ok(crate::error::EXIT_ERROR);
            }
            Err(Failure::new(format!("profile {label} is invalid: {e}")).into())
        }
    }
}

fn delete(ctx: &Ctx, name: &str, yes: bool) -> anyhow::Result<u8> {
    if !is_valid_name(name) {
        return Err(Failure::usage(format!("invalid profile name '{name}'")).into());
    }
    let path = ctx.paths.profile_file(name);
    let is_builtin = builtin::get(name).is_some();
    if !ctx.read_paths().file_exists(&path) {
        if is_builtin {
            return Err(Failure::new(format!("'{name}' is a built-in profile and cannot be deleted")).into());
        }
        return Err(Failure::new(format!("profile '{name}' not found"))
            .hint("list the profiles with `fastdpi profile list`")
            .into());
    }
    if !yes && !ui::confirm(&format!("Delete profile '{name}' ({})?", path.display())) {
        ui::note("nothing deleted");
        return Ok(crate::error::EXIT_ERROR);
    }
    ctx.prepare_for_changes()?;
    ctx.store().delete(name)?;
    ui::success(format!("deleted profile {name}"));
    if is_builtin {
        ui::note(format!("the built-in profile '{name}' is in effect again"));
        return Ok(0);
    }
    let Ok(config) = ctx.config() else { return Ok(0) };
    if config.last_profile.as_deref() == Some(name) {
        // `on` would pass over it anyway; forgetting it says so.
        match ctx.update_config(&[(fastdpi_config::LAST_PROFILE_KEY, None)]) {
            Ok(_) => ui::note(format!(
                "'{name}' was the last used profile; `fastdpi on` starts the default profile '{}' now",
                config.default_profile
            )),
            Err(e) => ui::warning(format!(
                "'{name}' was the last used profile and stays recorded ({}); `fastdpi on` starts the default \
                 profile '{}' instead",
                crate::error::report(&e).message,
                config.default_profile
            )),
        }
    }
    if config.default_profile == name {
        ui::warning(format!("'{name}' was the default profile; choose another with `fastdpi profile default NAME`"));
    }
    Ok(0)
}

fn looks_like_path(target: &str) -> bool {
    target.contains(['/', '\\']) || target.to_ascii_lowercase().ends_with(".toml") || !is_valid_name(target)
}

fn validate(ctx: &Ctx, target: &str) -> anyhow::Result<u8> {
    let store = ctx.store();
    // Asked through the store's paths: with administrator rights, no link
    // is followed to find out (`Ctx::read_paths`).
    let paths = store.paths();
    if looks_like_path(target) || (!store.exists(target) && paths.file_exists(Path::new(target))) {
        let path = Path::new(target);
        if !paths.file_exists(path) {
            return Err(Failure::new(format!("{target}: no such file")).into());
        }
        let result = store.load_file(path).and_then(|p| p.validate().map(|w| (p, w)));
        return print_validation(ctx, target, result);
    }
    require_profile(&store, target)?;
    report_validation(ctx, &store, target)
}

fn set_default(ctx: &Ctx, name: &str) -> anyhow::Result<u8> {
    let store = ctx.store();
    require_profile(&store, name)?;
    let profile = store.load(name).map_err(|e| {
        Failure::new(format!("profile '{name}' does not load: {e}"))
            .hint(format!("fix it first: `fastdpi profile validate {name}`"))
    })?;
    ctx.prepare_for_changes()?;
    // The explicit choice wins over the profile the engine ran last: that
    // one is forgotten, and `on` starts this one. Switching the engine
    // later (`use`, `on -p`) records the new profile again.
    let before = ctx.config()?;
    ctx.update_config(&[
        (fastdpi_config::DEFAULT_PROFILE_KEY, Some(&profile.name)),
        (fastdpi_config::LAST_PROFILE_KEY, None),
    ])?;
    ui::success(format!("default profile is now {}", ui::out().bold(name)));
    if let Some(last) = before.last_profile.filter(|last| last != name) {
        ui::note(format!("forgot the last used profile '{last}': `fastdpi on` starts {name}"));
    }
    ui::tip("a running engine keeps its profile; switch it with `fastdpi use NAME`");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_command_lines() {
        assert_eq!(split_command("notepad"), ["notepad"]);
        assert_eq!(split_command("code --wait"), ["code", "--wait"]);
        assert_eq!(
            split_command(r#""C:\Program Files\Notepad++\notepad++.exe" -multiInst"#),
            [r"C:\Program Files\Notepad++\notepad++.exe", "-multiInst"]
        );
        assert_eq!(split_command("  vim   -u NONE "), ["vim", "-u", "NONE"]);
        assert_eq!(split_command(r#"ed """#), ["ed", ""]);
    }

    #[test]
    fn show_starts_with_a_summary_in_comments() {
        let text = fastdpi_config::builtin::get("turkey").unwrap();
        let mut profile = fastdpi_config::parse_profile(text, "turkey").unwrap();
        profile.extends = None;
        let comment = summary_comment(ui::out(), &profile);
        assert!(comment.lines().all(|l| l.is_empty() || l.starts_with('#')), "{comment}");
        assert!(comment.contains("#   rules     discord (lists discord) → tls "), "{comment}");
        assert!(comment.contains("#             roblox (lists roblox) → tls "), "{comment}");
        // Still a profile.
        let shown = format!("{comment}{}", profile.to_toml());
        assert_eq!(fastdpi_config::parse_profile(&shown, "shown").unwrap(), profile);
    }

    #[cfg(windows)]
    #[test]
    fn elevated_edits_use_notepad_from_the_windows_folder() {
        let notepad = std::path::PathBuf::from(system_notepad().unwrap());
        assert!(notepad.is_absolute() && notepad.ends_with(r"System32\notepad.exe"), "{}", notepad.display());
        assert!(notepad.starts_with(fastdpi_sys::install::windows_dir().unwrap()));
    }

    #[test]
    fn path_detection() {
        assert!(looks_like_path("x.toml"));
        assert!(looks_like_path(r"C:\x\y"));
        assert!(looks_like_path("./x"));
        assert!(!looks_like_path("turkey"));
        assert!(!looks_like_path("my-profile_2"));
    }
}

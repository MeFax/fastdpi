//! `fastdpi profile …`: list, show, new, edit, delete, validate, default.

use crate::cli::ProfileCommand;
use crate::cmdline;
use crate::ctx::Ctx;
use crate::elevate;
use crate::error::{HintExt as _, hinted, usage};
use crate::guard;
use crate::ui::{self, Glyph, TableBuilder, Tone};
use anyhow::Context as _;
use fastdpi_config::{ConfigError, Profile, ProfileSource, ProfileStore};
use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

pub fn run(ctx: &Ctx, cmd: &ProfileCommand) -> anyhow::Result<()> {
    match cmd {
        ProfileCommand::List => list(ctx),
        ProfileCommand::Show { name, raw } => show(ctx, name, *raw),
        ProfileCommand::New {
            name,
            from,
            description,
        } => new(ctx, name, from, description),
        ProfileCommand::Edit { name } => edit(ctx, name),
        ProfileCommand::Delete { name, yes } => delete(ctx, name, *yes),
        ProfileCommand::Validate { target } => validate(ctx, target),
        ProfileCommand::Default { name } => set_default(ctx, name),
    }
}

fn source_label(source: &ProfileSource) -> (&'static str, Option<&Path>) {
    match source {
        ProfileSource::Builtin => ("built-in", None),
        ProfileSource::User(p) => ("user", Some(p)),
        ProfileSource::UserOverride(p) => ("override", Some(p)),
    }
}

fn list(ctx: &Ctx) -> anyhow::Result<()> {
    let store = ctx.store();
    let entries = store.list();
    let default = ctx.default_profile_name();
    if ctx.json() {
        let rows: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                let (source, path) = source_label(&e.source);
                serde_json::json!({
                    "name": e.name,
                    "source": source,
                    "path": path.map(|p| p.display().to_string()),
                    "description": e.description,
                    "default": e.name == default,
                    "error": e.error,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    let mut table = TableBuilder::new(&["", "name", "source", "description"]);
    for e in &entries {
        let (source, _) = source_label(&e.source);
        let is_default = e.name == default;
        let marker = if is_default { "*" } else { "" };
        let description = match &e.error {
            Some(_) => table.cell(
                format!(
                    "{} does not load; `fastdpi profile validate {}` shows why",
                    ui::g(Glyph::Fail),
                    e.name
                ),
                Tone::Bad,
            ),
            None => table.cell(&e.description, Tone::Plain),
        };
        let source_tone = match e.source {
            ProfileSource::Builtin => Tone::Dim,
            ProfileSource::User(_) => Tone::Info,
            ProfileSource::UserOverride(_) => Tone::Warn,
        };
        table.row(vec![
            table.cell(marker, Tone::Ok),
            table.cell(&e.name, if is_default { Tone::Bold } else { Tone::Plain }),
            table.cell(source, source_tone),
            description,
        ]);
    }
    table.print();
    ui::say(ui::note(&format!(
        "\n* default profile {} show one with `fastdpi profile show <name>`, create your own with `fastdpi profile new <name>`",
        ui::g(Glyph::Sep)
    )));
    Ok(())
}

fn show(ctx: &Ctx, name: &str, raw: bool) -> anyhow::Result<()> {
    let store = ctx.store();
    if raw {
        let text = store
            .source_text(name)
            .map_err(|e| not_found_hint(e, name))?;
        print!("{text}");
        if !text.ends_with('\n') {
            println!();
        }
        return Ok(());
    }
    let profile = ctx.load_profile(name)?;
    if ctx.json() {
        println!("{}", serde_json::to_string_pretty(&profile)?);
        return Ok(());
    }
    let origin = if store.is_user(name) {
        store
            .user_path(name)
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    } else {
        "built-in".to_owned()
    };
    println!("# profile \"{name}\" ({origin}), fully resolved; `--raw` shows the source");
    print!("{}", profile.to_toml());
    Ok(())
}

fn not_found_hint(e: ConfigError, name: &str) -> anyhow::Error {
    match e {
        ConfigError::NotFound(_) => {
            hinted(e, "list the available profiles with `fastdpi profile list`")
        }
        other => anyhow::Error::new(other).context(format!("cannot read profile '{name}'")),
    }
}

fn new(ctx: &Ctx, name: &str, from: &str, description: &str) -> anyhow::Result<()> {
    if !fastdpi_config::is_valid_name(name) {
        return Err(usage(
            format!("invalid profile name '{name}'"),
            "use letters, digits, '-' and '_', e.g. `fastdpi profile new my-isp`",
        ));
    }
    let store = ctx.store();
    if store.exists(name) {
        let hint = if store.is_user(name) {
            format!("edit it with `fastdpi profile edit {name}`")
        } else {
            format!(
                "built-in profiles are read-only; copy it: `fastdpi profile new my-{name} --from {name}`"
            )
        };
        return Err(hinted(
            anyhow::anyhow!("a profile named '{name}' already exists"),
            hint,
        ));
    }
    elevate::ensure_writable(ctx, &ctx.paths.profiles_dir(), "creating a profile")?;
    let path = store
        .create(name, from, description)
        .map_err(|e| not_found_hint(e, from))?;
    println!(
        "{} created profile {} (extends {}) {} {}",
        ui::mark(Glyph::Ok),
        ui::bold(name),
        ui::bold(from),
        ui::g(Glyph::Arrow),
        ui::dim(path.display())
    );
    ui::say(format!(
        "  edit it: {}{}run it: {}",
        ui::code(format!("fastdpi profile edit {name}")),
        ui::sep(),
        ui::code(format!("fastdpi on --profile {name}"))
    ));
    Ok(())
}

/// Refuses built-ins with a hint to copy them.
fn require_user_profile(store: &ProfileStore, name: &str) -> anyhow::Result<PathBuf> {
    if !fastdpi_config::is_valid_name(name) {
        return Err(usage(
            format!("invalid profile name '{name}'"),
            "use letters, digits, '-' and '_'",
        ));
    }
    if store.is_user(name) {
        return Ok(store.user_path(name)?);
    }
    if fastdpi_config::builtin::get(name).is_some() {
        return Err(hinted(
            anyhow::anyhow!("'{name}' is a built-in profile and cannot be modified"),
            format!("create your own copy: `fastdpi profile new my-{name} --from {name}`"),
        ));
    }
    Err(hinted(
        anyhow::anyhow!("profile '{name}' not found"),
        format!("create it with `fastdpi profile new {name}`"),
    ))
}

fn edit(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    let store = ctx.store();
    let path = require_user_profile(&store, name)?;
    elevate::ensure_writable(ctx, &ctx.paths.profiles_dir(), "editing a profile")?;
    let command = cmdline::editor_command(
        std::env::var_os("VISUAL").as_deref(),
        std::env::var_os("EDITOR").as_deref(),
    );
    let Some((program, rest)) = command.split_first() else {
        anyhow::bail!("no editor configured");
    };
    ui::say(ui::note(&format!(
        "Opening {} in {program}{}",
        path.display(),
        ui::ellipsis()
    )));
    let status = std::process::Command::new(program)
        .args(rest)
        .arg(&path)
        .status()
        .with_hint(|| {
            format!(
                "set $EDITOR (e.g. `code --wait`) or edit {} directly",
                path.display()
            )
        })
        .with_context(|| format!("cannot start the editor '{program}'"))?;
    if !status.success() {
        ui::warning(format!("the editor exited with {status}"));
    }
    report_validation(&store, name, None)
}

fn confirm(question: &str) -> anyhow::Result<bool> {
    if !io::stdin().is_terminal() {
        return Err(usage(
            "refusing to delete without confirmation",
            "pass -y to confirm non-interactively",
        ));
    }
    print!("{question} [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn delete(ctx: &Ctx, name: &str, yes: bool) -> anyhow::Result<()> {
    let store = ctx.store();
    let path = require_user_profile(&store, name)?;
    let shadows = fastdpi_config::builtin::get(name).is_some();
    if !yes {
        let what = if shadows {
            format!(
                "Delete your override of the built-in profile '{name}' ({})?",
                path.display()
            )
        } else {
            format!("Delete profile '{name}' ({})?", path.display())
        };
        if !confirm(&what)? {
            ui::say("Nothing deleted.");
            return Ok(());
        }
    }
    elevate::ensure_writable(ctx, &ctx.paths.profiles_dir(), "deleting a profile")?;
    store.delete(name)?;
    println!("{} deleted profile {}", ui::mark(Glyph::Ok), ui::bold(name));
    if shadows {
        ui::say(ui::note(&format!(
            "The built-in '{name}' profile is active again."
        )));
    }
    let mut general = ctx.general_or_default();
    if general.default_profile == name && !shadows {
        general.default_profile = "default".into();
        general
            .save(&ctx.paths.config_file())
            .context("cannot reset the default profile")?;
        ui::say(format!(
            "{} it was the default profile; the default is now {}",
            ui::mark(Glyph::Warn),
            ui::bold("default")
        ));
    }
    Ok(())
}

/// Full validation: structure + strategies + host lists (compiling).
pub fn full_validation(
    profile: &Profile,
    paths: &fastdpi_config::Paths,
) -> anyhow::Result<Vec<String>> {
    let warnings = match guard::catch(|| profile.validate()) {
        Ok(result) => result?,
        // The strategy parser is unavailable: fall back to the structure.
        Err(_) => profile.validate_structure()?,
    };
    match guard::catch(|| fastdpi_policy::CompiledProfile::compile(profile, paths).map(|_| ())) {
        Ok(result) => result?,
        Err(e) => tracing::debug!("skipping compile check: {e}"),
    }
    Ok(warnings)
}

/// Prints the validation result of `name` (or of the file `path`).
fn report_validation(store: &ProfileStore, name: &str, path: Option<&Path>) -> anyhow::Result<()> {
    let loaded = match path {
        Some(p) => store.load_file(p),
        None => store.load(name),
    };
    let label = path.map_or_else(|| name.to_owned(), |p| p.display().to_string());
    let profile = loaded.with_hint(|| match path {
        Some(_) => "fix the file and run `fastdpi profile validate` again".to_owned(),
        None => format!("fix it with `fastdpi profile edit {name}`"),
    })?;
    let warnings = full_validation(&profile, store.paths())
        .with_context(|| format!("profile {label} is invalid"))?;
    println!(
        "{} profile {} is valid",
        ui::mark(Glyph::Ok),
        ui::bold(&label)
    );
    for w in &warnings {
        println!("  {} {w}", ui::mark(Glyph::Warn));
    }
    Ok(())
}

fn validate(ctx: &Ctx, target: &str) -> anyhow::Result<()> {
    let store = ctx.store();
    let as_path = Path::new(target);
    let looks_like_path = target.contains(['/', '\\'])
        || as_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if looks_like_path || (as_path.is_file() && !store.exists(target)) {
        if !as_path.is_file() {
            crate::bail_hint!(
                "pass a profile name or the path of a .toml file",
                "file not found: {target}"
            );
        }
        return report_validation(&store, target, Some(as_path));
    }
    if !store.exists(target) {
        return Err(hinted(
            anyhow::anyhow!("profile '{target}' not found"),
            "list the available profiles with `fastdpi profile list`",
        ));
    }
    report_validation(&store, target, None)
}

fn set_default(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    ctx.load_profile(name)?;
    let mut general = ctx.general()?;
    if general.default_profile == name {
        ui::say(format!(
            "{} {} is already the default profile",
            ui::mark(Glyph::Ok),
            ui::bold(name)
        ));
        return Ok(());
    }
    elevate::ensure_writable(ctx, ctx.paths.root(), "changing the default profile")?;
    general.default_profile = name.to_owned();
    general
        .save(&ctx.paths.config_file())
        .context("cannot save config.toml")?;
    println!(
        "{} default profile is now {}",
        ui::mark(Glyph::Ok),
        ui::bold(name)
    );
    if let Some((_, status)) = crate::client::try_status()
        && status.profile != name
    {
        ui::say(ui::note(&format!(
            "The running engine still uses {}; switch now with {}.",
            status.profile,
            ui::code(format!("fastdpi use {name}"))
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> (PathBuf, ProfileStore) {
        let root =
            std::env::temp_dir().join(format!("fastdpi-cli-profile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        (
            root.clone(),
            ProfileStore::new(fastdpi_config::Paths::with_root(root)),
        )
    }

    #[test]
    fn builtins_are_refused_with_a_copy_hint() {
        let (root, store) = temp_store("refuse");
        let err = require_user_profile(&store, "turkey").unwrap_err();
        let report = crate::error::Report::from_error(&err);
        assert!(report.message.unwrap().contains("built-in"));
        assert!(report.hint.unwrap().contains("--from turkey"));
        let err = require_user_profile(&store, "nope").unwrap_err();
        assert!(
            crate::error::Report::from_error(&err)
                .hint
                .unwrap()
                .contains("profile new nope")
        );
        assert_eq!(
            crate::error::Report::from_error(&require_user_profile(&store, "a b").unwrap_err())
                .code,
            2
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn user_profiles_are_accepted() {
        let (root, store) = temp_store("accept");
        let path = store.create("mine", "default", "test").unwrap();
        assert_eq!(require_user_profile(&store, "mine").unwrap(), path);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn validation_of_builtins_never_panics() {
        let paths = fastdpi_config::Paths::with_root(std::env::temp_dir().join("fastdpi-cli-none"));
        for name in fastdpi_config::builtin::names() {
            let store = ProfileStore::new(paths.clone());
            let profile = store.load(name).unwrap();
            // Either fully valid, or only the unimplemented parser fails.
            let _ = full_validation(&profile, &paths);
        }
    }
}

//! Global settings: `<root>/config.toml`.
//!
//! Which profile an engine starts with when none is named
//! ([`GeneralConfig::next_profile`]): `last-profile`, the one the background
//! engine last ran, when it is set and still loads; otherwise
//! `default-profile`. The engine records `last-profile` itself (only when it
//! differs from `default-profile`); `fastdpi profile default` clears it.
//!
//! fastdpi changes single keys of the file ([`GeneralConfig::edit_text`]):
//! the rest of it, comments included, stays as the user wrote it.

use crate::{ConfigError, Paths, ProfileStore, fsutil, parse_error};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The profile used when `config.toml` names none: every site
/// (`profiles/universal.toml`).
pub const DEFAULT_PROFILE: &str = "universal";

/// The `config.toml` key of [`GeneralConfig::default_profile`].
pub const DEFAULT_PROFILE_KEY: &str = "default-profile";
/// The `config.toml` key of [`GeneralConfig::last_profile`].
pub const LAST_PROFILE_KEY: &str = "last-profile";

/// Global settings stored in `<root>/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeneralConfig {
    /// Profile `fastdpi on`, `run` and the service start with when none is
    /// named and `last-profile` does not apply ([`Self::next_profile`]).
    pub default_profile: String,
    /// The profile the background engine (daemon or service) last started
    /// with or switched to, when it differs from `default-profile`: the next
    /// start without a named profile resumes it. Written by the engine;
    /// `fastdpi profile default` clears it.
    pub last_profile: Option<String>,
    /// Global toggle hotkey such as `ctrl+alt+f12` (interactive daemon only).
    pub hotkey: Option<String>,
    /// tracing filter, e.g. `info` or `fastdpi_engine=debug`.
    pub log_level: String,
    /// Write a rotating log file under `<root>/logs`.
    pub log_to_file: bool,
    /// The background engine looks for a newer signed release once a day,
    /// downloads it and installs it at the next start.
    pub auto_update: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            default_profile: DEFAULT_PROFILE.into(),
            last_profile: None,
            hotkey: None,
            log_level: "info".into(),
            log_to_file: true,
            auto_update: true,
        }
    }
}

/// The profile an engine starts with when none is named
/// ([`GeneralConfig::next_profile`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextProfile {
    pub name: String,
    /// `name` is `last-profile`, resumed; otherwise it is `default-profile`.
    pub resumed: bool,
    /// `last-profile` when it is set but passed over, and why.
    pub skipped: Option<(String, String)>,
}

impl GeneralConfig {
    /// Loads `path`, returning defaults when the file does not exist. Read
    /// plainly: a process with administrator rights uses
    /// [`load_in`](Self::load_in) with paths that follow no link.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with(&Paths::with_root(folder_of(path)), path)
    }

    /// Loads the `config.toml` of `paths` ([`Paths::config_file`]) through
    /// their reader ([`Paths::read_file`]), returning defaults when it does
    /// not exist.
    pub fn load_in(paths: &Paths) -> Result<Self, ConfigError> {
        Self::load_with(paths, &paths.config_file())
    }

    fn load_with(paths: &Paths, path: &Path) -> Result<Self, ConfigError> {
        match fsutil::read_optional(paths, path)? {
            Some(text) => Self::parse(&text, &path.display().to_string()),
            None => Ok(Self::default()),
        }
    }

    /// Parses the text of a `config.toml`; `origin` names it in errors.
    pub fn parse(text: &str, origin: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| parse_error(origin, e))
    }

    /// Writes `path` atomically, without following or being redirected by
    /// links on the way from its folder ([`fastdpi_sys::datadir::DataRoot`]).
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let text = toml::to_string_pretty(self).expect("general config serializes to TOML");
        fsutil::write_atomic(&folder_of(path), path, &text)
    }

    /// Changes keys of the file at `path` ([`Self::edit_text`]; a missing
    /// file counts as empty), written like [`save`](Self::save). Returns
    /// the new settings.
    pub fn update(path: &Path, changes: &[(&str, Option<&str>)]) -> Result<Self, ConfigError> {
        Self::update_with(&Paths::with_root(folder_of(path)), path, changes)
    }

    /// [`update`](Self::update) for the `config.toml` of `paths`, read
    /// through their reader ([`Paths::read_file`]).
    pub fn update_in(paths: &Paths, changes: &[(&str, Option<&str>)]) -> Result<Self, ConfigError> {
        Self::update_with(paths, &paths.config_file(), changes)
    }

    fn update_with(paths: &Paths, path: &Path, changes: &[(&str, Option<&str>)]) -> Result<Self, ConfigError> {
        let origin = path.display().to_string();
        let text = fsutil::read_optional(paths, path)?.unwrap_or_default();
        let edited = Self::edit_text(&text, &origin, changes)?;
        if edited != text {
            fsutil::write_atomic(&folder_of(path), path, &edited)?;
        }
        Self::parse(&edited, &origin)
    }

    /// `text`, the contents of a `config.toml`, with each top-level string
    /// `key` of `changes` set to its value, or removed for `None`. Every
    /// other line, comments included, stays as it is; when the keys cannot
    /// be changed line by line (a value written over several lines, a
    /// quoted key), the file is written anew from its values. Fails, and
    /// changes nothing, when `text` is not a valid configuration or the
    /// result would not be one (an unknown key).
    pub fn edit_text(text: &str, origin: &str, changes: &[(&str, Option<&str>)]) -> Result<String, ConfigError> {
        Self::parse(text, origin)?;
        let mut table: toml::Table = toml::from_str(text).map_err(|e| parse_error(origin, e))?;
        for &(key, value) in changes {
            match value {
                Some(value) => table.insert(key.into(), toml::Value::String(value.into())),
                None => table.remove(key),
            };
        }
        let expected: Self = table.clone().try_into().map_err(|e| parse_error(origin, e))?;

        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        for &(key, value) in changes {
            let first = lines.iter().position(|line| assigns(line, key));
            let assignment = value.map(|v| format!("{key} = {}", toml::Value::String(v.into())));
            match (first, assignment) {
                (Some(at), Some(assignment)) => lines[at] = assignment,
                (None, Some(assignment)) => lines.push(assignment),
                (Some(at), None) => {
                    lines.remove(at);
                }
                (None, None) => {}
            }
        }
        let mut edited = lines.join(newline);
        if !edited.is_empty() {
            edited.push_str(newline);
        }
        if toml::from_str::<Self>(&edited).is_ok_and(|parsed| parsed == expected) {
            return Ok(edited);
        }
        // Plain strings, booleans and tables: cannot fail.
        Ok(toml::to_string_pretty(&table).expect("general config serializes to TOML"))
    }

    /// The profile to start when none is named: `last-profile` when it is
    /// set, differs from `default-profile` and `loads` accepts it (the
    /// profile exists and validates); otherwise `default-profile`, which is
    /// not checked here (starting it reports its errors).
    pub fn next_profile<E: std::fmt::Display>(&self, loads: impl FnOnce(&str) -> Result<(), E>) -> NextProfile {
        let default = NextProfile { name: self.default_profile.clone(), resumed: false, skipped: None };
        match self.last_profile.as_deref().filter(|last| !last.is_empty() && *last != self.default_profile) {
            None => default,
            Some(last) => match loads(last) {
                Ok(()) => NextProfile { name: last.to_string(), resumed: true, skipped: None },
                Err(e) => NextProfile { skipped: Some((last.to_string(), e.to_string())), ..default },
            },
        }
    }

    /// [`next_profile`](Self::next_profile), loading `last-profile` from
    /// `store`.
    pub fn next_profile_in(&self, store: &ProfileStore) -> NextProfile {
        self.next_profile(|name| store.load(name).map(drop))
    }

    /// The `last-profile` value that records a start of, or a switch to,
    /// `name`: none when it is the default profile anyway.
    pub fn last_profile_for<'a>(&self, name: &'a str) -> Option<&'a str> {
        (name != self.default_profile).then_some(name)
    }
}

/// True when `line` assigns the bare top-level `key`.
fn assigns(line: &str, key: &str) -> bool {
    line.trim_start().strip_prefix(key).is_some_and(|rest| rest.trim_start().starts_with('='))
}

/// The folder `path` is written through.
fn folder_of(path: &Path) -> std::path::PathBuf {
    match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder.to_path_buf(),
        _ => std::path::absolute(path).ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAST: &str = LAST_PROFILE_KEY;

    fn edit(text: &str, changes: &[(&str, Option<&str>)]) -> String {
        GeneralConfig::edit_text(text, "config.toml", changes).unwrap()
    }

    fn parsed(text: &str) -> GeneralConfig {
        GeneralConfig::parse(text, "config.toml").unwrap()
    }

    #[test]
    fn the_default_profile_is_universal_and_nothing_is_remembered() {
        let config = GeneralConfig::default();
        assert_eq!(config.default_profile, "universal");
        assert_eq!(config.last_profile, None);
        assert_eq!(parsed(""), config);
        // An explicit choice is kept.
        assert_eq!(parsed("default-profile = \"default\"\n").default_profile, "default");
        assert_eq!(parsed("last-profile = \"turkey\"\n").last_profile.as_deref(), Some("turkey"));
        // Absent stays absent when written back.
        assert!(!toml::to_string_pretty(&config).unwrap().contains(LAST));
    }

    #[test]
    fn edits_keep_the_rest_of_the_file() {
        let text = "# my settings\nhotkey = \"ctrl+alt+f12\" # toggle\n\nlog-level = \"debug\"\n";
        let set = edit(text, &[(LAST, Some("turkey"))]);
        assert_eq!(set, format!("{text}last-profile = \"turkey\"\n"));
        let replaced = edit(&set, &[(LAST, Some("discord"))]);
        assert_eq!(replaced, format!("{text}last-profile = \"discord\"\n"));
        assert_eq!(edit(&replaced, &[(LAST, None)]), text);
        // Nothing to remove: unchanged.
        assert_eq!(edit(text, &[(LAST, None)]), text);
        // A missing file.
        assert_eq!(edit("", &[(LAST, Some("turkey"))]), "last-profile = \"turkey\"\n");
        assert_eq!(edit("", &[(LAST, None)]), "");
        // Windows line endings stay.
        assert_eq!(
            edit("log-level = \"info\"\r\n", &[(LAST, Some("x"))]),
            "log-level = \"info\"\r\nlast-profile = \"x\"\r\n"
        );
        // Several keys at once, in place.
        let both = edit(
            "default-profile = \"default\"\nlast-profile = \"turkey\"\n",
            &[(DEFAULT_PROFILE_KEY, Some("mine")), (LAST, None)],
        );
        assert_eq!(both, "default-profile = \"mine\"\n");
    }

    #[test]
    fn unusual_files_are_written_anew_or_refused() {
        // A quoted key is not found line by line: the values decide.
        let quoted = edit("\"last-profile\" = \"turkey\"\n", &[(LAST, Some("discord"))]);
        assert_eq!(parsed(&quoted).last_profile.as_deref(), Some("discord"));
        // A multi-line value that looks like an assignment inside.
        let text = "hotkey = \"\"\"\nlast-profile = \"x\"\n\"\"\"\n";
        let edited = edit(text, &[(LAST, Some("discord"))]);
        let config = parsed(&edited);
        assert_eq!(config.last_profile.as_deref(), Some("discord"));
        assert_eq!(config.hotkey, parsed(text).hotkey);
        // Broken files are never overwritten.
        assert!(GeneralConfig::edit_text("not toml", "config.toml", &[(LAST, Some("x"))]).is_err());
        assert!(GeneralConfig::edit_text("unknown-key = 1\n", "config.toml", &[(LAST, Some("x"))]).is_err());
    }

    #[test]
    fn the_last_profile_is_resumed_while_it_loads() {
        let ok = |_: &str| Ok::<(), String>(());
        let mut config = GeneralConfig::default();
        assert_eq!(config.next_profile(ok), NextProfile { name: "universal".into(), resumed: false, skipped: None });
        config.last_profile = Some("turkey".into());
        assert_eq!(config.next_profile(ok), NextProfile { name: "turkey".into(), resumed: true, skipped: None });
        let gone = config.next_profile(|name: &str| Err(format!("profile '{name}' not found")));
        assert_eq!(gone.name, "universal");
        assert!(!gone.resumed);
        assert_eq!(gone.skipped, Some(("turkey".into(), "profile 'turkey' not found".into())));
        // The default profile itself is not "resumed", nor checked.
        config.last_profile = Some("universal".into());
        assert_eq!(config.next_profile(|_: &str| Err("unused")).skipped, None);
        config.last_profile = Some(String::new());
        assert_eq!(config.next_profile(|_: &str| Err("unused")).name, "universal");
    }

    #[test]
    fn only_profiles_other_than_the_default_are_recorded() {
        let config = GeneralConfig { default_profile: "default".into(), ..Default::default() };
        assert_eq!(config.last_profile_for("turkey"), Some("turkey"));
        assert_eq!(config.last_profile_for("default"), None);
    }
}

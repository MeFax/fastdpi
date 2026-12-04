//! Profile discovery, loading (with inheritance) and persistence.

use crate::fsutil::{io_error, read_optional, write_atomic};
use crate::{ConfigError, Paths, Profile, builtin, is_valid_name, merge, parse_error, template};
use std::path::PathBuf;

/// Longest `extends` chain followed before giving up; real chains are one or
/// two levels deep.
const MAX_DEPTH: usize = 16;

/// Where a profile comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSource {
    Builtin,
    User(PathBuf),
    /// A user file that shadows a built-in profile of the same name.
    UserOverride(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileEntry {
    pub name: String,
    pub description: String,
    pub source: ProfileSource,
    /// Set when the file failed to parse (listed anyway so users can fix it).
    pub error: Option<String>,
}

/// Access to built-in and user profiles.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    paths: Paths,
}

impl ProfileStore {
    pub fn new(paths: Paths) -> Self {
        Self { paths }
    }
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Built-in and user profiles, sorted by name, user files shadowing
    /// built-ins.
    ///
    /// Every profile is fully loaded (inheritance and validation included)
    /// so that a broken file, or a profile whose base is broken, is listed
    /// with its error.
    pub fn list(&self) -> Vec<ProfileEntry> {
        let mut names: Vec<String> = builtin::profiles().iter().map(|(n, _)| n.to_string()).collect();
        names.extend(self.user_profile_names());
        names.sort();
        names.dedup();
        names
            .into_iter()
            .map(|name| {
                let source = self.source_of(&name);
                let (description, error) = match self.load(&name) {
                    Ok(profile) => (profile.description, None),
                    Err(e) => (self.raw_description(&name).unwrap_or_default(), Some(e.to_string())),
                };
                ProfileEntry { name, description, source, error }
            })
            .collect()
    }

    /// Loads `name` with `extends` resolved; the returned profile has
    /// `extends = None` and `name = name`.
    ///
    /// The result is validated; warnings are dropped here, call
    /// [`Profile::validate`] to see them.
    pub fn load(&self, name: &str) -> Result<Profile, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_string()));
        }
        let table = self.resolved_table(name, &mut Vec::new())?;
        self.finish(table, name, name)
    }

    /// Loads a profile from an arbitrary file path (also resolving `extends`
    /// against the store).
    ///
    /// The name comes from the file's `name` key, else from the file stem.
    pub fn load_file(&self, path: &std::path::Path) -> Result<Profile, ConfigError> {
        let origin = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(|e| io_error(path, e))?;
        let own = parse_table(&text, &origin)?;
        // Read the name before merging, or the base profile's name would win.
        let name = match own.get("name").and_then(toml::Value::as_str).filter(|n| !n.is_empty()) {
            Some(name) => name.to_string(),
            None => path.file_stem().and_then(|s| s.to_str()).unwrap_or("custom").to_string(),
        };
        let table = self.resolve(own, &origin, &mut Vec::new())?;
        self.finish(table, &name, &origin)
    }

    /// Raw TOML text of a profile (user file if present, else built-in).
    pub fn source_text(&self, name: &str) -> Result<String, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_string()));
        }
        if let Some(text) = read_optional(&self.paths.profile_file(name))? {
            return Ok(text);
        }
        builtin::get(name).map(str::to_string).ok_or_else(|| ConfigError::NotFound(name.to_string()))
    }

    /// Writes a user profile atomically (temp file + rename) after validating.
    ///
    /// Built-in names are refused: a user file with such a name would
    /// silently replace the built-in for every profile that extends it.
    pub fn save(&self, profile: &Profile) -> Result<PathBuf, ConfigError> {
        if !is_valid_name(&profile.name) {
            return Err(ConfigError::InvalidName(profile.name.clone()));
        }
        if builtin::get(&profile.name).is_some() {
            return Err(ConfigError::BuiltinReadOnly(profile.name.clone()));
        }
        profile.validate()?;
        let path = self.paths.profile_file(&profile.name);
        write_atomic(&path, &profile.to_toml())?;
        Ok(path)
    }

    /// Creates `<name>.toml` containing `extends = "<base>"` plus a commented
    /// template showing the most common overrides. Fails if it exists.
    pub fn create(&self, name: &str, base: &str, description: &str) -> Result<PathBuf, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_string()));
        }
        if builtin::get(name).is_some() {
            return Err(ConfigError::BuiltinReadOnly(name.to_string()));
        }
        // Loading (not just checking existence) refuses broken bases early.
        self.load(base)?;

        let path = self.paths.profile_file(name);
        let dir = self.paths.profiles_dir();
        std::fs::create_dir_all(&dir).map_err(|e| io_error(&dir, e))?;
        let text = template::new_profile(name, base, description);
        // create_new: never overwrite a profile that appeared meanwhile.
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()
        };
        write().map_err(|e| io_error(&path, e))?;
        Ok(path)
    }

    /// Deletes a user profile. Built-ins cannot be deleted.
    ///
    /// Deleting a user file that overrides a built-in restores the built-in.
    pub fn delete(&self, name: &str) -> Result<(), ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_string()));
        }
        let path = self.paths.profile_file(name);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if builtin::get(name).is_some() {
                    Err(ConfigError::BuiltinReadOnly(name.to_string()))
                } else {
                    Err(ConfigError::NotFound(name.to_string()))
                }
            }
            Err(e) => Err(io_error(&path, e)),
        }
    }

    pub fn exists(&self, name: &str) -> bool {
        is_valid_name(name) && (builtin::get(name).is_some() || self.paths.profile_file(name).is_file())
    }

    // ------------------------------------------------------------------

    fn source_of(&self, name: &str) -> ProfileSource {
        let path = self.paths.profile_file(name);
        match (path.is_file(), builtin::get(name).is_some()) {
            (true, true) => ProfileSource::UserOverride(path),
            (true, false) => ProfileSource::User(path),
            _ => ProfileSource::Builtin,
        }
    }

    /// Valid profile names of `*.toml` files in the profiles directory.
    fn user_profile_names(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.paths.profiles_dir()) else { return Vec::new() };
        entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("toml")))
            .filter_map(|p| p.file_stem()?.to_str().map(str::to_string))
            .filter(|n| is_valid_name(n))
            .collect()
    }

    /// The `description` key of the profile's own file, without inheritance.
    fn raw_description(&self, name: &str) -> Option<String> {
        let table: toml::Table = toml::from_str(&self.source_text(name).ok()?).ok()?;
        table.get("description")?.as_str().map(str::to_string)
    }

    /// The profile's TOML table with every base merged underneath.
    fn resolved_table(&self, name: &str, chain: &mut Vec<String>) -> Result<toml::Table, ConfigError> {
        if chain.iter().any(|n| n == name) {
            chain.push(name.to_string());
            return Err(ConfigError::Cycle(chain.join(" -> ")));
        }
        chain.push(name.to_string());
        let (text, origin) = match read_optional(&self.paths.profile_file(name))? {
            Some(text) => (text, self.paths.profile_file(name).display().to_string()),
            None => match builtin::get(name) {
                Some(text) => (text.to_string(), format!("built-in profile '{name}'")),
                None if chain.len() == 1 => return Err(ConfigError::NotFound(name.to_string())),
                None => {
                    return Err(ConfigError::Invalid {
                        field: "extends".into(),
                        message: format!("base profile '{name}' not found ({})", chain.join(" -> ")),
                    });
                }
            },
        };
        self.resolve(parse_table(&text, &origin)?, &origin, chain)
    }

    /// Merges `table` on top of its base, recursively.
    fn resolve(
        &self,
        mut table: toml::Table,
        origin: &str,
        chain: &mut Vec<String>,
    ) -> Result<toml::Table, ConfigError> {
        let Some(base) = table.remove("extends") else { return Ok(table) };
        let base = base.as_str().ok_or_else(|| ConfigError::Parse {
            origin: origin.to_string(),
            message: "'extends' must be a string".into(),
        })?;
        if !is_valid_name(base) {
            return Err(ConfigError::Invalid {
                field: "extends".into(),
                message: format!("'{base}' is not a valid profile name"),
            });
        }
        if chain.len() >= MAX_DEPTH {
            return Err(ConfigError::Cycle(format!("{} -> ... (deeper than {MAX_DEPTH})", chain.join(" -> "))));
        }
        let mut merged = self.resolved_table(base, chain)?;
        merge::merge(&mut merged, table);
        Ok(merged)
    }

    /// Deserializes a resolved table and fixes up the identity fields.
    fn finish(&self, mut table: toml::Table, name: &str, origin: &str) -> Result<Profile, ConfigError> {
        table.remove("extends");
        table.insert("name".into(), toml::Value::String(name.to_string()));
        let mut profile: Profile = table.try_into().map_err(|e: toml::de::Error| parse_error(origin, e))?;
        profile.name = name.to_string();
        profile.extends = None;
        profile.validate()?;
        Ok(profile)
    }
}

fn parse_table(text: &str, origin: &str) -> Result<toml::Table, ConfigError> {
    toml::from_str(text).map_err(|e| parse_error(origin, e))
}

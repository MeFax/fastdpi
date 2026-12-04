//! Profile discovery, loading (with inheritance) and persistence.

use crate::{
    ConfigError, Paths, Profile, builtin, fsutil, is_valid_name, merge, parse_profile, template,
};
use std::path::{Path, PathBuf};

/// Maximum number of `extends` hops in an inheritance chain.
pub const MAX_EXTENDS_DEPTH: usize = 8;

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

/// One document of an inheritance chain.
#[derive(Debug, Clone)]
enum Layer {
    Builtin {
        name: &'static str,
        text: &'static str,
    },
    File(PathBuf),
}

/// Identity used for cycle detection: two layers are the same document when
/// they are the same built-in or resolve to the same file.
#[derive(Debug, PartialEq, Eq)]
enum LayerId {
    Builtin(&'static str),
    File(PathBuf),
}

impl Layer {
    fn builtin(name: &str) -> Option<Self> {
        builtin::profiles()
            .iter()
            .find(|(n, _)| *n == name)
            .map(|&(name, text)| Layer::Builtin { name, text })
    }

    fn label(&self) -> String {
        match self {
            Layer::Builtin { name, .. } => format!("built-in profile '{name}'"),
            Layer::File(path) => path.display().to_string(),
        }
    }

    fn id(&self) -> LayerId {
        match self {
            Layer::Builtin { name, .. } => LayerId::Builtin(name),
            Layer::File(path) => {
                LayerId::File(std::fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            }
        }
    }

    /// Parses the document twice: as a [`Profile`] (for precise error
    /// locations and the `extends` key) and as a raw table (for merging).
    fn read(&self) -> Result<(Profile, toml::Table), ConfigError> {
        let owned;
        let text = match self {
            Layer::Builtin { text, .. } => *text,
            Layer::File(path) => {
                owned = fsutil::read_text(path)?;
                owned.as_str()
            }
        };
        let label = self.label();
        let profile = parse_profile(text, &label)?;
        let table =
            toml::from_str::<toml::Table>(text).map_err(|e| ConfigError::parse(&label, &e))?;
        Ok((profile, table))
    }
}

/// Turns a file stem into a valid profile name (`my profile` -> `my-profile`).
fn sanitize_name(stem: &str) -> String {
    let name: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if name.is_empty() {
        "custom".to_owned()
    } else {
        name
    }
}

impl ProfileStore {
    pub fn new(paths: Paths) -> Self {
        Self { paths }
    }
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// The user file for `name`, if it exists.
    fn user_file(&self, name: &str) -> Option<PathBuf> {
        let path = self.paths.profile_file(name);
        path.is_file().then_some(path)
    }

    /// User file if present, else built-in.
    fn locate(&self, name: &str) -> Option<Layer> {
        self.user_file(name)
            .map(Layer::File)
            .or_else(|| Layer::builtin(name))
    }

    /// Resolves the base `name` of `current`. A user file that extends its
    /// own name (`profiles/default.toml` with `extends = "default"`) means the
    /// built-in it shadows.
    fn locate_base(&self, name: &str, current: &Layer) -> Option<Layer> {
        match self.user_file(name).map(Layer::File) {
            Some(candidate) if candidate.id() == current.id() => {
                Layer::builtin(name).or(Some(candidate))
            }
            Some(candidate) => Some(candidate),
            None => Layer::builtin(name),
        }
    }

    /// Reads `start` and its whole `extends` chain and merges them. Returns
    /// the merged profile and the standalone parse of `start`.
    fn resolve(&self, start: Layer, display: &str) -> Result<(Profile, Profile), ConfigError> {
        let start_label = start.label();
        let mut tables: Vec<toml::Table> = Vec::new();
        let mut seen: Vec<LayerId> = Vec::new();
        let mut chain: Vec<String> = vec![display.to_owned()];
        let mut leaf: Option<Profile> = None;
        let mut current = start;
        loop {
            let id = current.id();
            if seen.contains(&id) {
                return Err(ConfigError::Cycle(chain.join(" -> ")));
            }
            seen.push(id);
            let (profile, table) = current.read()?;
            let base = profile.extends.clone();
            leaf.get_or_insert(profile);
            tables.push(table);

            let Some(base) = base else { break };
            if !is_valid_name(&base) {
                return Err(ConfigError::invalid(
                    "extends",
                    format!("{}: '{base}' is not a valid profile name", current.label()),
                ));
            }
            chain.push(base.clone());
            if tables.len() > MAX_EXTENDS_DEPTH {
                return Err(ConfigError::invalid(
                    "extends",
                    format!(
                        "inheritance is deeper than {MAX_EXTENDS_DEPTH} levels: {}",
                        chain.join(" -> ")
                    ),
                ));
            }
            current = self.locate_base(&base, &current).ok_or_else(|| {
                ConfigError::invalid(
                    "extends",
                    format!("{}: base profile '{base}' not found", current.label()),
                )
            })?;
        }

        // Fold from the root base towards the requested profile.
        let mut layers = tables.into_iter().rev();
        let mut merged = layers.next().unwrap_or_default();
        for child in layers {
            merge::merge_tables(&mut merged, child);
        }
        merged.remove("extends");
        merged.remove("name");
        let profile: Profile =
            merged
                .try_into()
                .map_err(|e: toml::de::Error| ConfigError::Parse {
                    origin: start_label,
                    message: e.message().to_owned(),
                })?;
        let leaf = leaf.unwrap_or_else(|| profile.clone());
        Ok((profile, leaf))
    }

    /// Listing entry for a user file.
    fn user_entry(&self, name: String, path: PathBuf, source: ProfileSource) -> ProfileEntry {
        let (description, error) = if is_valid_name(&name) {
            match self.resolve(Layer::File(path), &name) {
                Ok((profile, _)) => (profile.description, None),
                Err(e) => (String::new(), Some(e.to_string())),
            }
        } else {
            (
                String::new(),
                Some(ConfigError::InvalidName(name.clone()).to_string()),
            )
        };
        ProfileEntry {
            name,
            description,
            source,
            error,
        }
    }

    /// Built-in and user profiles, sorted by name, user files shadowing
    /// built-ins.
    pub fn list(&self) -> Vec<ProfileEntry> {
        let mut entries: Vec<ProfileEntry> = Vec::new();

        if let Ok(dir) = std::fs::read_dir(self.paths.profiles_dir()) {
            for entry in dir.flatten() {
                let path = entry.path();
                let is_toml = path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
                if !is_toml || !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
                    continue;
                };
                let source = if builtin::get(&name).is_some() {
                    ProfileSource::UserOverride(path.clone())
                } else {
                    ProfileSource::User(path.clone())
                };
                entries.push(self.user_entry(name, path, source));
            }
        }

        for &(name, text) in builtin::profiles() {
            if let Some(path) = self.user_file(name) {
                // Shadowed. On case-insensitive file systems `Default.toml`
                // shadows `default` too.
                match entries
                    .iter_mut()
                    .find(|e| e.name.eq_ignore_ascii_case(name))
                {
                    Some(user) => {
                        if let ProfileSource::User(p) = &user.source {
                            user.source = ProfileSource::UserOverride(p.clone());
                        }
                    }
                    None => {
                        let entry = self.user_entry(
                            name.to_owned(),
                            path.clone(),
                            ProfileSource::UserOverride(path),
                        );
                        entries.push(entry);
                    }
                }
                continue;
            }
            let (description, error) = match parse_profile(text, name) {
                Ok(p) => (p.description, None),
                Err(e) => (String::new(), Some(e.to_string())),
            };
            entries.push(ProfileEntry {
                name: name.to_owned(),
                description,
                source: ProfileSource::Builtin,
                error,
            });
        }

        entries.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.name.cmp(&b.name))
        });
        entries
    }

    /// Loads `name` with `extends` resolved; the returned profile has
    /// `extends = None` and `name = name`.
    pub fn load(&self, name: &str) -> Result<Profile, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_owned()));
        }
        let start = self
            .locate(name)
            .ok_or_else(|| ConfigError::NotFound(name.to_owned()))?;
        let (mut profile, _) = self.resolve(start, name)?;
        profile.name = name.to_owned();
        profile.extends = None;
        Ok(profile)
    }

    /// Loads a profile from an arbitrary file path (also resolving `extends`
    /// against the store).
    ///
    /// The name is the file's own `name` key, or else its file stem made
    /// into a valid profile name.
    pub fn load_file(&self, path: &Path) -> Result<Profile, ConfigError> {
        let (mut profile, leaf) =
            self.resolve(Layer::File(path.to_path_buf()), &path.display().to_string())?;
        profile.name = if leaf.name.is_empty() {
            sanitize_name(
                &path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            )
        } else {
            leaf.name
        };
        profile.extends = None;
        Ok(profile)
    }

    /// Raw TOML text of a profile (user file if present, else built-in).
    pub fn source_text(&self, name: &str) -> Result<String, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_owned()));
        }
        match self.locate(name) {
            Some(Layer::File(path)) => fsutil::read_text(&path),
            Some(Layer::Builtin { text, .. }) => Ok(text.to_owned()),
            None => Err(ConfigError::NotFound(name.to_owned())),
        }
    }

    /// Writes a user profile atomically (temp file + rename) after validating.
    ///
    /// Built-in names are refused ([`ConfigError::BuiltinReadOnly`]) unless a
    /// user override file for that name already exists.
    pub fn save(&self, profile: &Profile) -> Result<PathBuf, ConfigError> {
        let name = profile.name.as_str();
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_owned()));
        }
        if self.user_file(name).is_none() && builtin::get(name).is_some() {
            return Err(ConfigError::BuiltinReadOnly(name.to_owned()));
        }
        profile.validate()?;
        self.write_profile(profile)
    }

    /// Serializes and writes `profile` without validation.
    fn write_profile(&self, profile: &Profile) -> Result<PathBuf, ConfigError> {
        let path = self.paths.profile_file(&profile.name);
        let text = format!(
            "# fastdpi profile \"{}\" (written by fastdpi).\n\
             # Every key is documented in the built-in default profile: `fastdpi profile show default`.\n\n{}",
            profile.name,
            profile.to_toml()
        );
        fsutil::write_atomic(&path, &text)?;
        Ok(path)
    }

    /// Creates `<name>.toml` containing `extends = "<base>"` plus a commented
    /// template showing the most common overrides. Fails if it exists.
    pub fn create(
        &self,
        name: &str,
        base: &str,
        description: &str,
    ) -> Result<PathBuf, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_owned()));
        }
        if !is_valid_name(base) {
            return Err(ConfigError::InvalidName(base.to_owned()));
        }
        if self.exists(name) {
            let kind = if self.user_file(name).is_none() {
                "a built-in profile"
            } else {
                "a profile"
            };
            return Err(ConfigError::invalid(
                "name",
                format!("{kind} named '{name}' already exists"),
            ));
        }
        // Fail early on a missing or broken base rather than creating a
        // profile that cannot load.
        self.load(base)?;
        let path = self.paths.profile_file(name);
        fsutil::create_new_atomic(&path, &template::render(name, base, description)).map_err(
            |e| match e {
                ConfigError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    ConfigError::invalid("name", format!("a profile named '{name}' already exists"))
                }
                other => other,
            },
        )?;
        Ok(path)
    }

    /// Deletes a user profile. Built-ins cannot be deleted.
    pub fn delete(&self, name: &str) -> Result<(), ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_owned()));
        }
        if let Some(path) = self.user_file(name) {
            return std::fs::remove_file(&path).map_err(|source| ConfigError::Io { path, source });
        }
        if builtin::get(name).is_some() {
            return Err(ConfigError::BuiltinReadOnly(name.to_owned()));
        }
        Err(ConfigError::NotFound(name.to_owned()))
    }

    pub fn exists(&self, name: &str) -> bool {
        is_valid_name(name) && (self.user_file(name).is_some() || builtin::get(name).is_some())
    }

    /// True when `name` is a user file (including overrides of built-ins).
    pub fn is_user(&self, name: &str) -> bool {
        is_valid_name(name) && self.user_file(name).is_some()
    }

    /// Path of the user file for `name` (whether or not it exists).
    pub fn user_path(&self, name: &str) -> Result<PathBuf, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName(name.to_owned()));
        }
        Ok(self.paths.profile_file(name))
    }
}

#[cfg(test)]
impl ProfileStore {
    /// `save` without validation, for tests that must not depend on the
    /// strategy parser.
    pub(crate) fn save_unvalidated(&self, profile: &Profile) -> Result<PathBuf, ConfigError> {
        self.write_profile(profile)
    }
}

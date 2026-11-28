//! Profile discovery, loading (with inheritance) and persistence.

use crate::{ConfigError, Paths, Profile};
use std::path::PathBuf;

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
    pub fn list(&self) -> Vec<ProfileEntry> {
        todo!("fastdpi-config: ProfileStore::list")
    }

    /// Loads `name` with `extends` resolved; the returned profile has
    /// `extends = None` and `name = name`.
    pub fn load(&self, name: &str) -> Result<Profile, ConfigError> {
        let _ = name;
        todo!("fastdpi-config: ProfileStore::load")
    }

    /// Loads a profile from an arbitrary file path (also resolving `extends`
    /// against the store).
    pub fn load_file(&self, path: &std::path::Path) -> Result<Profile, ConfigError> {
        let _ = path;
        todo!("fastdpi-config: ProfileStore::load_file")
    }

    /// Raw TOML text of a profile (user file if present, else built-in).
    pub fn source_text(&self, name: &str) -> Result<String, ConfigError> {
        let _ = name;
        todo!("fastdpi-config: ProfileStore::source_text")
    }

    /// Writes a user profile atomically (temp file + rename) after validating.
    pub fn save(&self, profile: &Profile) -> Result<PathBuf, ConfigError> {
        let _ = profile;
        todo!("fastdpi-config: ProfileStore::save")
    }

    /// Creates `<name>.toml` containing `extends = "<base>"` plus a commented
    /// template showing the most common overrides. Fails if it exists.
    pub fn create(&self, name: &str, base: &str, description: &str) -> Result<PathBuf, ConfigError> {
        let _ = (name, base, description);
        todo!("fastdpi-config: ProfileStore::create")
    }

    /// Deletes a user profile. Built-ins cannot be deleted.
    pub fn delete(&self, name: &str) -> Result<(), ConfigError> {
        let _ = name;
        todo!("fastdpi-config: ProfileStore::delete")
    }

    pub fn exists(&self, name: &str) -> bool {
        let _ = name;
        todo!("fastdpi-config: ProfileStore::exists")
    }
}

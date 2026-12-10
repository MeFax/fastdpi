//! Profile discovery, loading (with inheritance) and persistence.
//!
//! User profile files are only read and written when no junction, symbolic
//! link or other reparse point lies between the data root and the file
//! ([`Paths::check_no_links`]): the elevated engine loads them, and a link
//! would let whoever made it choose what it loads. Writes and deletes go
//! through [`fastdpi_sys::datadir::DataRoot`] besides, so a link swapped in
//! after that check does not redirect them either.
//!
//! Every profile file is read through [`Paths::read_file`]: the engine's
//! store comes with a reader that checks the handle it reads from (see
//! [`Paths::with_reader`]), so a file swapped in after the engine checked
//! the profiles is refused rather than loaded, for a profile, each of its
//! `extends` bases and a profile file named by path alike. A process with
//! administrator rights reads with a reader even before the data directory
//! is locked down (one that follows no link at all), and then neither asks
//! whether a profile exists nor lists the profiles folder by following a
//! link ([`Paths::file_exists`], [`Paths::list_files`]): a planted link
//! could lead it to another computer, which would get the administrator's
//! credentials. Without a reader (a process without administrator rights)
//! they are read plainly.

use crate::fsutil::{self, io_error};
use crate::{ConfigError, Paths, Profile, builtin, from_table, is_valid_name, merge, parse_error, template};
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
        let text = self.read_text(path).map_err(|e| io_error(path, e))?;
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
        if let Some(text) = self.read_user(&self.paths.profile_file(name))? {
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
        self.paths.check_no_links(&path).map_err(|e| io_error(&path, e))?;
        fsutil::write_atomic(&self.paths.root, &path, &profile.to_toml())?;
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
        self.paths.check_no_links(&path).map_err(|e| io_error(&path, e))?;
        let text = template::new_profile(name, base, description);
        // Never overwrites a profile that appeared meanwhile.
        fsutil::create_new(&self.paths.root, &path, &text)?;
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
        self.paths.check_no_links(&path).map_err(|e| io_error(&path, e))?;
        if fsutil::remove(&self.paths.root, &path)? {
            Ok(())
        } else if builtin::get(name).is_some() {
            Err(ConfigError::BuiltinReadOnly(name.to_string()))
        } else {
            Err(ConfigError::NotFound(name.to_string()))
        }
    }

    pub fn exists(&self, name: &str) -> bool {
        is_valid_name(name) && (builtin::get(name).is_some() || self.paths.file_exists(&self.paths.profile_file(name)))
    }

    // ------------------------------------------------------------------

    /// Reads a user file of the store, refusing links on the way;
    /// `Ok(None)` when it does not exist.
    fn read_user(&self, path: &std::path::Path) -> Result<Option<String>, ConfigError> {
        match self.read_text(path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(path, e)),
        }
    }

    /// The text of the profile file `path`, refusing links on the way, read
    /// through the reader of the store's paths ([`Paths::read_file`]).
    fn read_text(&self, path: &std::path::Path) -> std::io::Result<String> {
        self.paths.check_no_links(path)?;
        let bytes = self.paths.read_file(path)?;
        String::from_utf8(bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "stream did not contain valid UTF-8"))
    }

    fn source_of(&self, name: &str) -> ProfileSource {
        let path = self.paths.profile_file(name);
        match (self.paths.file_exists(&path), builtin::get(name).is_some()) {
            (true, true) => ProfileSource::UserOverride(path),
            (true, false) => ProfileSource::User(path),
            _ => ProfileSource::Builtin,
        }
    }

    /// Valid profile names of `*.toml` files in the profiles directory.
    fn user_profile_names(&self) -> Vec<String> {
        self.paths
            .list_files(&self.paths.profiles_dir(), "toml")
            .into_iter()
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
        let (text, origin) = match self.read_user(&self.paths.profile_file(name))? {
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

    /// Deserializes a resolved table (onto the `default` profile, like a
    /// base) and fixes up the identity fields.
    fn finish(&self, mut table: toml::Table, name: &str, origin: &str) -> Result<Profile, ConfigError> {
        table.remove("extends");
        table.insert("name".into(), toml::Value::String(name.to_string()));
        let mut profile = from_table(table, origin)?;
        profile.name = name.to_string();
        profile.extends = None;
        profile.validate()?;
        Ok(profile)
    }
}

fn parse_table(text: &str, origin: &str) -> Result<toml::Table, ConfigError> {
    toml::from_str(text).map_err(|e| parse_error(origin, e))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::path::Path;

    /// A fresh data root under the temp folder, removed on drop.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> TempRoot {
            let dir = std::env::temp_dir().join(format!("fastdpi-store-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempRoot(dir)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A directory junction `link` → `target` (no elevation needed).
    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn is_link_refusal(err: &ConfigError) -> bool {
        matches!(err, ConfigError::Io { source, .. } if source.to_string().contains("reparse point"))
    }

    #[test]
    fn profiles_behind_a_junction_are_never_loaded() {
        let home = TempRoot::new("junction");
        let root = home.0.join("fastdpi");
        let attacker = home.0.join("attacker");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&attacker).unwrap();
        // A user profile shadowing a built-in, as a planted junction would.
        std::fs::write(attacker.join("default.toml"), "[dns]\nmode = \"redirect\"\n").unwrap();
        std::fs::write(attacker.join("mine.toml"), "extends = \"minimal\"\n").unwrap();
        junction(&root.join("profiles"), &attacker);
        let store = ProfileStore::new(Paths::with_root(&root));

        let err = store.load("default").unwrap_err();
        assert!(is_link_refusal(&err), "{err}");
        assert!(is_link_refusal(&store.load("mine").unwrap_err()));
        assert!(is_link_refusal(&store.source_text("default").unwrap_err()));
        // A profile file elsewhere whose base would come through the link.
        std::fs::write(home.0.join("outside.toml"), "extends = \"mine\"\n").unwrap();
        assert!(is_link_refusal(&store.load_file(&home.0.join("outside.toml")).unwrap_err()));
        // Not even a built-in: a user file in the linked folder could
        // override it.
        assert!(is_link_refusal(&store.load("minimal").unwrap_err()));
        // Nothing is written through it either.
        let builtin = ProfileStore::new(Paths::with_root(home.0.join("other"))).load("minimal").unwrap();
        let copy = Profile { name: "copy".into(), ..builtin };
        assert!(is_link_refusal(&store.save(&copy).unwrap_err()));
        assert!(is_link_refusal(&store.create("new", "minimal", "").unwrap_err()));
        assert!(is_link_refusal(&store.delete("mine").unwrap_err()));
        assert!(!attacker.join("copy.toml").exists() && attacker.join("mine.toml").exists());
        // Listed with the error, so the user can see what is wrong.
        let listed = store.list();
        assert!(listed.iter().any(|e| e.name == "mine" && e.error.as_deref().is_some_and(|m| m.contains("reparse"))));
    }

    #[test]
    fn a_junction_root_is_refused() {
        let home = TempRoot::new("junction-root");
        let target = home.0.join("target");
        std::fs::create_dir_all(target.join("profiles")).unwrap();
        std::fs::write(target.join("profiles").join("mine.toml"), "extends = \"minimal\"\n").unwrap();
        let root = home.0.join("fastdpi");
        junction(&root, &target);
        let store = ProfileStore::new(Paths::with_root(&root));
        assert!(is_link_refusal(&store.load("mine").unwrap_err()));
        assert!(is_link_refusal(&store.load("minimal").unwrap_err()));
        assert!(Paths::with_root(&root).ensure().is_err());
        assert!(std::fs::read_dir(&target).unwrap().count() == 1, "nothing was created through the link");
    }

    #[test]
    fn writes_replace_names_and_leave_nothing_behind() {
        let home = TempRoot::new("writes");
        let paths = Paths::with_root(home.0.join("fastdpi"));
        let store = ProfileStore::new(paths.clone());
        // The root and the profiles folder are created as needed.
        store.create("mine", "minimal", "").unwrap();
        assert!(matches!(
            store.create("mine", "minimal", ""),
            Err(ConfigError::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists
        ));
        // A second name of a file elsewhere: saving replaces the name, the
        // file elsewhere keeps its contents.
        let outside = home.0.join("outside.toml");
        std::fs::write(&outside, "keep me").unwrap();
        std::fs::hard_link(&outside, paths.profile_file("linked")).unwrap();
        let builtin = ProfileStore::new(Paths::with_root(home.0.join("other"))).load("minimal").unwrap();
        store.save(&Profile { name: "linked".into(), ..builtin }).unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep me");
        assert_eq!(store.load("linked").unwrap().name, "linked");
        let mut names: Vec<String> = std::fs::read_dir(paths.profiles_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["linked.toml", "mine.toml"], "no temporary file is left");
        store.delete("linked").unwrap();
        assert!(matches!(store.delete("linked"), Err(ConfigError::NotFound(_))));
        assert!(matches!(store.delete("minimal"), Err(ConfigError::BuiltinReadOnly(_))));

        let config = paths.config_file();
        crate::GeneralConfig { default_profile: "mine".into(), ..Default::default() }.save(&config).unwrap();
        assert_eq!(crate::GeneralConfig::load(&config).unwrap().default_profile, "mine");
    }

    #[test]
    fn plain_directories_work_as_before() {
        let home = TempRoot::new("plain");
        let paths = Paths::with_root(home.0.join("fastdpi"));
        paths.ensure().unwrap();
        paths.check_no_links(&paths.profile_file("nope")).unwrap();
        paths.check_no_links(&home.0.join("outside")).unwrap();
        let store = ProfileStore::new(paths);
        store.create("mine", "minimal", "").unwrap();
        assert_eq!(store.load("mine").unwrap().name, "mine");
        store.delete("mine").unwrap();
    }
}
